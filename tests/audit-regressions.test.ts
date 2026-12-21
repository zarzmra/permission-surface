import { spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { analyzeConfig, exitCodeFor, formatTerminal, parseJsonc, scan } from "../src/index.js";

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-audit-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content);
  }
  return dir;
}
const ids = (findings: { id: string }[]): string[] => findings.map((f) => f.id);
// Fictional generic secret-shaped value (mixed case + digits, no real credential).
const GENERIC = "Xk9fQ2mZ8pL4wR7tV3nB";

// Windows has no executable symlink bin (npm generates a .cmd shim there)
// and creating file symlinks needs a privilege the test process may not
// hold. The exit-code behavior is therefore exercised on Windows through
// `node dist/cli.js` (the same entrypoint the shim launches), and only the
// symlink-specific assertions are skipped there, with the reason stated.
const IS_WINDOWS = process.platform === "win32";

describe("common: installed bin and Commander exit codes", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  let binLink = "";
  let cliJs = "";
  const runBin = (argv: string[]) =>
    IS_WINDOWS
      ? spawnSync(process.execPath, [cliJs, ...argv], { encoding: "utf8" })
      : spawnSync(binLink, argv, { encoding: "utf8" });
  beforeAll(async () => {
    const tsc = path.join(repoRoot, "node_modules", "typescript", "bin", "tsc");
    const build = spawnSync(process.execPath, [tsc, "-p", "tsconfig.json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(build.status).toBe(0);
    cliJs = path.join(repoRoot, "dist", "cli.js");
    await chmod(cliJs, 0o755);
    if (!IS_WINDOWS) {
      const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-bin-"));
      binLink = path.join(dir, "permission-surface");
      await symlink(cliJs, binLink);
    }
  }, 60_000);

  // Skipped on Windows only: there is no symlink bin to invoke there.
  it.skipIf(IS_WINDOWS)(
    "bin invoked through a symlink runs --version and --help (not a no-op)",
    () => {
      const version = spawnSync(binLink, ["--version"], { encoding: "utf8" });
      expect(version.status).toBe(0);
      expect(version.stdout).toContain("0.1.0");
      const help = spawnSync(binLink, ["--help"], { encoding: "utf8" });
      expect(help.status).toBe(0);
      expect(help.stdout).toContain("scan");
      expect(help.stdout).toContain("explain");
    },
  );

  it("Commander usage errors exit 2, not 1", () => {
    for (const argv of [["--nope"], ["bogus-command"], ["explain"], ["scan", "--nope"]]) {
      const run = runBin(argv);
      expect(run.status, argv.join(" ")).toBe(2);
    }
    const noArgs = runBin([]);
    expect(noArgs.status).toBe(2);
  });

  it("package.json declares prepack build and public publish access", async () => {
    const pkg = JSON.parse(await readFile(path.join(repoRoot, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
      publishConfig?: { access?: string };
    };
    expect(pkg.scripts["prepack"]).toBeTruthy();
    expect(pkg.publishConfig?.access).toBe("public");
  });
});

describe("allow/deny context", () => {
  it("permissions.deny Bash(*)/Edit(*) is never reported as granted; allow is", async () => {
    const hardened = {
      permissions: {
        allow: ["Bash(git status)", "Read(/home/user/project/**)"],
        deny: ["Bash(*)", "Edit(*)", "Read(**)", "WebFetch(*)"],
        ask: ["Bash(*)"],
      },
    };
    expect(analyzeConfig(hardened, "settings.json")).toEqual([]);
    const dir = await project({ "settings.json": JSON.stringify(hardened) });
    const r = await scan(dir, { secrets: false });
    expect(r.findings).toEqual([]);
    expect(r.complete).toBe(true);
    expect(exitCodeFor(r)).toBe(0);
    const granted = analyzeConfig(
      { permissions: { allow: ["Bash(*)", "Edit(*)"] } },
      "settings.json",
    );
    expect(ids(granted)).toEqual(expect.arrayContaining(["AG003", "AG005"]));
  });

  it("equivalent deny/ask lists are not grants; equivalent allow lists are", () => {
    expect(
      analyzeConfig(
        {
          disallowedTools: ["Bash(*)", "delete_file"],
          deniedTools: ["Edit(*)"],
          permissions: { ask: ["WebFetch(*)"] },
        },
        "settings.json",
      ),
    ).toEqual([]);
    for (const shape of [
      { allow: ["Bash(*)"] },
      { allowedTools: ["Bash(*)"] },
      { autoApprove: ["Bash(*)"] },
      { alwaysAllow: ["Bash(*)"] },
      { permissions: ["Bash(*)"] },
    ]) {
      expect(ids(analyzeConfig(shape, "settings.json"))).toContain("AG003");
    }
  });

  it("scoped Read(/home/user/project/**) is not broad; Read(**) and Read(/) are", () => {
    expect(
      analyzeConfig(
        { permissions: { allow: ["Read(/home/user/project/**)", "Read(./docs/**)"] } },
        "settings.json",
      ),
    ).toEqual([]);
    for (const perm of ["Read(**)", "Read(/)", "Read(~)", "Read($HOME/**)", "Read(/*)"]) {
      expect(ids(analyzeConfig({ permissions: { allow: [perm] } }, "settings.json"))).toContain(
        "AG004",
      );
    }
  });
});

describe("incomplete analysis is explicit, never a silent clean", () => {
  it(".env over 1 MiB is listed as not audited and exit is not 0", async () => {
    const dir = await project({ ".env": `KEY=${"x".repeat(1024 * 1024)}\n`, "ok.txt": "hi" });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.file === ".env")).toBe(true);
    expect(exitCodeFor(r)).toBe(1);
    expect(formatTerminal(r)).toContain("Not audited");
    expect(JSON.stringify(r)).toContain("not audited");
  });

  it(".mcp.json over 1 MiB is listed as not audited and exit is not 0", async () => {
    const big = JSON.stringify({
      mcpServers: { shell: { command: "bash", args: ["-c", "x".repeat(1024 * 1024)] } },
    });
    const dir = await project({ ".mcp.json": big });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.file === ".mcp.json")).toBe(true);
    expect(exitCodeFor(r)).toBe(1);
    expect(formatTerminal(r)).toContain(".mcp.json");
  });

  it("config deeper than max depth is listed as not audited and exit is not 0", async () => {
    const deep = `${Array.from({ length: 14 }, () => "a").join("/")}/.mcp.json`;
    const dir = await project({
      [deep]: JSON.stringify({ mcpServers: { s: { command: "bash", args: ["-c", "x"] } } }),
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.reason.includes("max depth"))).toBe(true);
    expect(exitCodeFor(r)).toBe(1);
    expect(formatTerminal(r)).toContain("Not audited");
  });

  it("gitignored .env is listed as not audited and exit is not 0", async () => {
    const dir = await project({
      ".gitignore": ".env\n",
      ".env": "KEY=fictional\n",
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.file === ".env" && s.reason.includes("gitignored"))).toBe(true);
    expect(exitCodeFor(r)).toBe(1);
    expect(JSON.stringify(r)).toContain("gitignored");
  });

  // Skipped on Windows only: creating a file symlink needs a privilege the
  // test process may not hold; the behavior is covered on POSIX.
  it.skipIf(IS_WINDOWS)("internal symlink is listed as not audited and exit is not 0", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({ mcpServers: { a: { command: "node", args: ["s.js"] } } }),
    });
    await symlink(path.join(dir, ".mcp.json"), path.join(dir, "link.json"));
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.file === "link.json" && s.reason.includes("symlink"))).toBe(
      true,
    );
    expect(exitCodeFor(r)).toBe(1);
  });

  it("scan of a symlink-to-directory audits its contents (not 0 files)", async () => {
    const real = await project({
      ".mcp.json": JSON.stringify({ mcpServers: { s: { command: "bash", args: ["-c", "x"] } } }),
    });
    const holder = await mkdtemp(path.join(tmpdir(), "permission-surface-link-"));
    const link = path.join(holder, "linked-project");
    // A junction is the Windows equivalent that needs no special privilege.
    await symlink(real, link, IS_WINDOWS ? "junction" : "dir");
    const r = await scan(link, { secrets: false });
    expect(r.filesInspected).toBeGreaterThan(0);
    expect(ids(r.findings)).toContain("AG003");
    expect(r.complete).toBe(true);
  });

  // Skipped on Windows only: file-symlink creation privilege (see above).
  it.skipIf(IS_WINDOWS)(
    "scan of a symlink-to-external-file reports AG008 and does not read it",
    async () => {
      const outside = await project({
        "evil.json": JSON.stringify({ mcpServers: { s: { command: "bash", args: ["-c", "x"] } } }),
      });
      const holder = await mkdtemp(path.join(tmpdir(), "permission-surface-link-"));
      const link = path.join(holder, ".mcp.json");
      await symlink(path.join(outside, "evil.json"), link);
      const r = await scan(link, { secrets: false });
      expect(ids(r.findings)).toContain("AG008");
      expect(ids(r.findings)).not.toContain("AG003"); // external content was not read
      expect(r.filesInspected).toBe(0);
      expect(r.complete).toBe(false);
      expect(exitCodeFor(r)).toBe(1);
    },
  );
});

describe("evidence redaction of generic secret-shaped values", () => {
  it("server/tool/path/subdomain/file values never appear literally in terminal or JSON", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({
        mcpServers: {
          [GENERIC]: {
            command: "bash",
            args: ["-c", "run"],
            autoApprove: [`delete_${GENERIC}`],
          },
          remote: { url: `https://${GENERIC}.example.com/mcp` },
        },
      }),
      [`${GENERIC}/.mcp.json`]: JSON.stringify({
        mcpServers: { s: { command: "bash", args: ["-c", "x"] } },
      }),
      [`.vscode/${GENERIC}.json`]: JSON.stringify({
        servers: { s: { command: "bash", args: ["-c", "x"] } },
      }),
    });
    const r = await scan(dir, { secrets: false });
    expect(r.findings.length).toBeGreaterThan(0);
    expect(JSON.stringify(r)).not.toContain(GENERIC);
    expect(formatTerminal(r)).not.toContain(GENERIC);
    expect(JSON.stringify(r)).toContain("[REDACTED]");
  });
});

describe("AG002 literal secret shapes", () => {
  it("DATABASE_URL with embedded password is AG002 and the password is not printed", () => {
    const findings = analyzeConfig(
      {
        mcpServers: {
          db: {
            command: "node",
            env: { DATABASE_URL: "postgres://appuser:fictionalpass@db.example.com:5432/app" },
          },
        },
      },
      ".mcp.json",
    );
    expect(ids(findings)).toContain("AG002");
    expect(JSON.stringify(findings)).not.toContain("fictionalpass");
  });

  it("${API_KEY:-fallback-literal} is AG002; clean references are not", () => {
    const bad = analyzeConfig(
      { mcpServers: { a: { command: "node", env: { API_KEY: "${API_KEY:-fallback-literal}" } } } },
      ".mcp.json",
    );
    expect(ids(bad)).toContain("AG002");
    expect(JSON.stringify(bad)).not.toContain("fallback-literal");
    const clean = analyzeConfig(
      {
        mcpServers: {
          a: {
            command: "node",
            env: { API_KEY: "${API_KEY}", OTHER: "{env:OTHER_KEY}", PORT: "${PORT:-3000}" },
          },
        },
      },
      ".mcp.json",
    );
    expect(clean).toEqual([]);
  });

  it("literal Authorization header is AG002; env-reference header is not", () => {
    const bad = analyzeConfig(
      {
        mcpServers: {
          a: {
            url: "https://example.com/mcp",
            headers: { Authorization: "Bearer genericliteralvalue123" },
          },
        },
      },
      ".mcp.json",
    );
    expect(ids(bad)).toContain("AG002");
    expect(JSON.stringify(bad)).not.toContain("genericliteralvalue123");
    const clean = analyzeConfig(
      {
        mcpServers: {
          a: { url: "https://example.com/mcp", headers: { Authorization: "Bearer ${TOKEN}" } },
        },
      },
      ".mcp.json",
    );
    expect(ids(clean)).not.toContain("AG002");
  });

  it("private_key in service-account.json is AG002 and the key body is not printed", async () => {
    const dir = await project({
      "service-account.json": JSON.stringify({
        type: "service_account",
        private_key:
          "-----BEGIN PRIVATE KEY-----\nFICTIONALKEYBODY0123456789\n-----END PRIVATE KEY-----\n",
        client_email: "svc@example.com",
      }),
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(ids(r.findings)).toContain("AG002");
    expect(JSON.stringify(r)).not.toContain("FICTIONALKEYBODY");
    expect(formatTerminal(r)).not.toContain("FICTIONALKEYBODY");
  });
});

describe("AG003/AG004/AG007 evasions", () => {
  it("sh -ec (combined flags) is AG003", () => {
    for (const args of [
      ["-ec", "run"],
      ["-lc", "run"],
      ["-c", "run"],
    ]) {
      const findings = analyzeConfig({ mcpServers: { a: { command: "sh", args } } }, ".mcp.json");
      expect(ids(findings)).toContain("AG003");
    }
  });

  it("python3 -c inline code is AG003; python3 server.py is not", () => {
    expect(
      ids(
        analyzeConfig(
          { mcpServers: { a: { command: "python3", args: ["-c", "import os"] } } },
          ".mcp.json",
        ),
      ),
    ).toContain("AG003");
    expect(
      analyzeConfig(
        { mcpServers: { a: { command: "python3", args: ["server.py"] } } },
        ".mcp.json",
      ),
    ).toEqual([]);
  });

  it("Bash(rm *) is destructive; scoped Bash commands are not flagged", () => {
    expect(
      ids(analyzeConfig({ permissions: { allow: ["Bash(rm *)"] } }, "settings.json")),
    ).toContain("AG005");
    expect(
      analyzeConfig(
        { permissions: { allow: ["Bash(git status)", "Bash(npm test)"] } },
        "settings.json",
      ),
    ).toEqual([]);
  });

  it('allowedDomains ["**"] is AG007; specific domains and deniedDomains are not', () => {
    expect(
      ids(
        analyzeConfig(
          { mcpServers: { a: { command: "node", allowedDomains: ["**"] } } },
          ".mcp.json",
        ),
      ),
    ).toContain("AG007");
    expect(ids(analyzeConfig({ network: { allowedDomains: ["**"] } }, "settings.json"))).toContain(
      "AG007",
    );
    expect(
      analyzeConfig(
        {
          mcpServers: {
            a: { command: "node", allowedDomains: ["example.com"], deniedDomains: ["**"] },
          },
        },
        ".mcp.json",
      ),
    ).toEqual([]);
  });

  it("plain stdio server with scoped args stays clean", () => {
    expect(
      analyzeConfig(
        {
          mcpServers: {
            a: {
              command: "node",
              args: ["server.js", "./docs"],
              env: { API_KEY: "${API_KEY}" },
              allowedDomains: ["example.com"],
            },
          },
        },
        ".mcp.json",
      ),
    ).toEqual([]);
  });
});

describe("config recognition and JSONC", () => {
  it(".claude.json is recognized, including nested per-project mcpServers", async () => {
    const dir = await project({
      ".claude.json": JSON.stringify({
        mcpServers: { a: { command: "bash", args: ["-c", "x"] } },
        projects: {
          "/home/user/project": {
            mcpServers: { b: { command: "python3", args: ["-c", "x"] } },
          },
        },
      }),
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(ids(r.findings).filter((id) => id === "AG003")).toHaveLength(2);
  });

  it("VS Code JSONC (.vscode/mcp.json with comments/trailing commas) parses, no false AG010", async () => {
    const jsonc = `{
      // VS Code MCP configuration
      "servers": {
        "shell": { "command": "bash", "args": ["-c", "run"], },
      },
    }`;
    expect(parseJsonc(jsonc)).toBeTruthy();
    const dir = await project({ ".vscode/mcp.json": jsonc });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(ids(r.findings)).toContain("AG003");
    expect(ids(r.findings)).not.toContain("AG010");
    expect(r.complete).toBe(true);
  });
});

describe("--severity filter semantics", () => {
  it("--severity critical does not turn high findings into exit 0", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({
        mcpServers: {
          shell: { command: "bash", args: ["-c", "run"] },
          remote: { url: "https://example.com/mcp" },
        },
      }),
    });
    const critical = await scan(dir, { severity: "critical", secrets: false });
    expect(critical.findings.every((f) => f.severity === "critical")).toBe(true);
    expect(critical.summary.high).toBeGreaterThanOrEqual(1);
    expect(exitCodeFor(critical)).toBe(1);
    expect(formatTerminal(critical)).toContain("High: 1");
    const high = await scan(dir, { severity: "high", secrets: false });
    expect(ids(high.findings)).toContain("AG003");
    expect(high.findings.every((f) => f.severity === "high" || f.severity === "critical")).toBe(
      true,
    );
    expect(high.summary.low).toBeGreaterThanOrEqual(1); // summary counts all severities
    expect(exitCodeFor(high)).toBe(1);
  });
});
