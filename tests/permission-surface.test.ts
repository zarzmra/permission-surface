import { mkdtemp, mkdir, readFile, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  analyzeConfig,
  exitCodeFor,
  explain,
  extractServers,
  formatTerminal,
  parseGitignore,
  redact,
  scan,
} from "../src/index.js";
import { createProgram } from "../src/cli.js";

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content);
  }
  return dir;
}
// Fictional npm-shaped token that Secretlint detects (checksum-free format).
const FAKE_GHP = "npm_" + "a".repeat(36);

describe("scan", () => {
  it("clean project has no findings", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({
        mcpServers: {
          fs: { command: "node", args: ["server.js", "./docs"], env: { KEY: "${MY_KEY}" } },
        },
      }),
      "README.md": "# hi\n",
    });
    const r = await scan(dir);
    expect(r.findings).toEqual([]);
    expect(r.configurationsFound).toBe(1);
    expect(exitCodeFor(r)).toBe(0);
    expect(formatTerminal(r)).toContain("No findings");
  });
  it("detects a simulated secret via secretlint and redacts it", async () => {
    const dir = await project({ "config.txt": `token = "${FAKE_GHP}"\n` });
    const r = await scan(dir);
    const f = r.findings.find((x) => x.id === "AG001");
    expect(f).toBeTruthy();
    expect(f?.source).toBe("secretlint");
    expect(f?.line).toBe(1);
    expect(JSON.stringify(r)).not.toContain(FAKE_GHP);
    expect(exitCodeFor(r)).toBe(1);
  });
  it("--no-secrets skips secret scan", async () => {
    const dir = await project({ "config.txt": `token = "${FAKE_GHP}"\n` });
    const r = await scan(dir, { secrets: false });
    expect(r.findings.filter((x) => x.id === "AG001")).toEqual([]);
  });
  it("severity filter keeps only high and above", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({
        mcpServers: {
          remote: { url: "https://example.com/mcp" },
          shell: { command: "bash", args: ["-c", "run"] },
        },
      }),
    });
    const all = await scan(dir);
    expect(all.findings.map((f) => f.id)).toContain("AG006");
    const high = await scan(dir, { severity: "high" });
    expect(high.findings.every((f) => f.severity === "high" || f.severity === "critical")).toBe(
      true,
    );
    expect(high.findings.map((f) => f.id)).toContain("AG003");
  });
  it("ignores node_modules and .gitignore entries", async () => {
    const dir = await project({
      ".gitignore": "ignored.txt\n",
      "ignored.txt": FAKE_GHP,
      "node_modules/pkg/index.js": FAKE_GHP,
      "ok.txt": "hello",
    });
    const r = await scan(dir);
    expect(r.findings).toEqual([]);
  });
  // Skipped on Windows only: creating a file symlink needs a privilege the
  // test process may not hold; the behavior is covered on POSIX.
  it.skipIf(process.platform === "win32")(
    "symlink escaping root -> AG008 and content not scanned",
    async () => {
      const outside = await project({ "secret.txt": FAKE_GHP });
      const dir = await project({ "ok.txt": "hi" });
      await symlink(path.join(outside, "secret.txt"), path.join(dir, "link.txt"));
      const r = await scan(dir);
      expect(r.findings.map((f) => f.id)).toContain("AG008");
      expect(r.findings.filter((f) => f.id === "AG001")).toEqual([]);
    },
  );
  it(".env presence -> AG009/AG002 without reading contents", async () => {
    const dir = await project({ ".env": `KEY=${FAKE_GHP}\n` });
    const r = await scan(dir);
    expect(r.findings.map((f) => f.id)).toEqual(expect.arrayContaining(["AG009", "AG002"]));
    expect(JSON.stringify(r)).not.toContain(FAKE_GHP);
  });
  it("oversized files are skipped", async () => {
    const dir = await project({ "big.txt": FAKE_GHP + "x".repeat(5000) });
    const r = await scan(dir, { maxFileBytes: 100 });
    expect(r.filesInspected).toBe(0);
    expect(r.findings).toEqual([]);
  });
  it("invalid config JSON -> AG010", async () => {
    const dir = await project({ ".mcp.json": "{ nope" });
    const r = await scan(dir, { secrets: false });
    expect(r.findings.map((f) => f.id)).toContain("AG010");
  });
  it("does not modify any file", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({ mcpServers: { a: { command: "bash", args: ["-c", "x"] } } }),
    });
    const file = path.join(dir, ".mcp.json");
    const before = await stat(file);
    const contentBefore = await readFile(file, "utf8");
    await scan(dir);
    const after = await stat(file);
    expect(after.mtimeMs).toBe(before.mtimeMs);
    expect(await readFile(file, "utf8")).toBe(contentBefore);
  });
  it("missing target throws", async () => {
    await expect(scan("/definitely/not/here-xyz")).rejects.toThrow("Target not found");
  });
});

describe("analyzeConfig", () => {
  it("flags broad filesystem, literal secret env, sensitive ref, escape path", () => {
    const findings = analyzeConfig(
      {
        mcpServers: {
          fs: {
            command: "node",
            args: ["/", "../../etc", "./.env"],
            env: { API_KEY: "literal-secret-value" },
          },
        },
      },
      ".mcp.json",
    );
    expect(findings.map((f) => f.id)).toEqual(
      expect.arrayContaining(["AG004", "AG008", "AG009", "AG002"]),
    );
    expect(JSON.stringify(findings)).not.toContain("literal-secret-value");
  });
  it("env reference is not flagged as literal secret", () => {
    const findings = analyzeConfig(
      { mcpServers: { a: { command: "node", env: { API_KEY: "${API_KEY}" } } } },
      ".mcp.json",
    );
    expect(findings).toEqual([]);
  });
  it("plain stdio server is not flagged as dangerous", () => {
    expect(
      analyzeConfig(
        { mcpServers: { a: { command: "npx", args: ["-y", "some-server"] } } },
        ".mcp.json",
      ),
    ).toEqual([]);
  });
  it("remote http is high, https without auth is AG006 low + AG010", () => {
    const http = analyzeConfig(
      { mcpServers: { a: { url: "http://example.com/mcp?token=abc" } } },
      ".mcp.json",
    );
    expect(http.find((f) => f.id === "AG006")?.severity).toBe("high");
    expect(JSON.stringify(http)).not.toContain("token=abc");
    const https = analyzeConfig(
      { mcpServers: { a: { url: "https://example.com/mcp" } } },
      ".mcp.json",
    );
    expect(https.map((f) => f.id)).toEqual(expect.arrayContaining(["AG006", "AG010"]));
  });
  it("destructive pre-approved tools and wildcard network", () => {
    const findings = analyzeConfig(
      {
        mcpServers: {
          a: { command: "node", autoApprove: ["delete_file", "read_file"], allowedDomains: ["*"] },
        },
      },
      ".mcp.json",
    );
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(["AG005", "AG007"]));
  });
  it("unrestricted agent permissions", () => {
    const findings = analyzeConfig(
      { permissions: { allow: ["Bash(*)", "Edit(*)", "WebFetch(*)", "Read(/)"] } },
      "settings.json",
    );
    expect(findings.map((f) => f.id)).toEqual(
      expect.arrayContaining(["AG003", "AG005", "AG007", "AG004"]),
    );
  });
  it("extractServers handles opencode shape", () => {
    expect(
      extractServers({ mcp: { servers: { a: { type: "local", command: ["node"] } } } }),
    ).toHaveLength(1);
    expect(extractServers({ nope: true })).toEqual([]);
  });
});

describe("helpers and CLI", () => {
  it("gitignore matcher", () => {
    const matchers = parseGitignore("# comment\nignored.txt\nbuild/\n*.log\n");
    expect(matchers.some((m) => m("ignored.txt", false))).toBe(true);
    expect(matchers.some((m) => m("app.log", false))).toBe(true);
    expect(matchers.some((m) => m("src/index.ts", false))).toBe(false);
  });
  it("redact and explain", () => {
    expect(redact("Bearer abc.def")).not.toContain("abc.def");
    expect(explain("AG001")?.title).toContain("secret");
    expect(explain("AG999")).toBeUndefined();
  });
  it("CLI help and explain", async () => {
    const program = createProgram();
    let out = "";
    program.configureOutput({ writeOut: (s) => (out += s) });
    program.exitOverride();
    await expect(program.parseAsync(["node", "cli", "--help"])).rejects.toThrow();
    expect(out).toContain("scan");
    const p2 = createProgram();
    let out2 = "";
    const orig = console.log;
    console.log = (s: string) => (out2 += s);
    try {
      await p2.parseAsync(["node", "cli", "explain", "AG004"]);
    } finally {
      console.log = orig;
    }
    expect(out2).toContain("Broad filesystem access");
  });
});
