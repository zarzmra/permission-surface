import { mkdir, mkdtemp, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  analyzeConfig,
  compileGitignore,
  exitCodeFor,
  explain,
  extractServers,
  formatTerminal,
  isBroadPath,
  parseJsonc,
  redact,
  scan,
  scanSecrets,
} from "../src/index.js";

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-behavior-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content);
  }
  return dir;
}
const ids = (findings: { id: string }[]): string[] => findings.map((f) => f.id);

describe("redact", () => {
  it("redacts every known credential shape and keeps ordinary identifiers", () => {
    const cases: [string, string][] = [
      ["postgres://user:fictionalpass@db.example.com/app", "fictionalpass"],
      ["${API_KEY:-fallback-literal}", "fallback-literal"],
      ["Authorization: Bearer genericliteralvalue123", "genericliteralvalue123"],
      ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signaturepart", "eyJhbGci"],
      ["ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"],
      ["api_key = literalvalue123", "literalvalue123"],
      ["0123456789abcdef0123456789abcdef", "0123456789abcdef"],
      ["abcdefgh12345678", "abcdefgh12345678"],
      ["AbCdEfGhIjKlMnOpQrStUvWxYzAb", "AbCdEfGh"],
      ["abcdefghijklmnopqrstuvwxyz0123456789abcd", "abcdefghijklmnopqrstuvwxyz"],
    ];
    for (const [input, secret] of cases) {
      expect(redact(input), input).not.toContain(secret);
      expect(redact(input)).toContain("[REDACTED]");
    }
    expect(redact("permission-surface settings.json my-server")).toBe(
      "permission-surface settings.json my-server",
    );
  });
});

describe("parseJsonc", () => {
  it("handles block/line comments, trailing commas, and comment-like strings", () => {
    const parsed = parseJsonc(`{
      /* block
         comment */
      "url": "https://example.com/a//b", // line comment
      "note": "not /* a comment */ and \\"quoted\\"",
      "list": [1, 2,],
      "nested": { "a": true, },
    }`) as Record<string, unknown>;
    expect(parsed["url"]).toBe("https://example.com/a//b");
    expect(parsed["note"]).toContain("not /* a comment */");
    expect(parsed["list"]).toEqual([1, 2]);
    expect(parsed["nested"]).toEqual({ a: true });
    expect(parseJsonc('{"a": "x,}"}')).toEqual({ a: "x,}" });
    expect(() => parseJsonc("{ nope")).toThrow();
  });
});

describe("gitignore class and rule edge cases", () => {
  it("literal ] and ^ in classes, escaped hyphen", () => {
    expect(compileGitignore("[]a]x.txt\n").isIgnored("]x.txt", false)).toBe(true);
    expect(compileGitignore("[]a]x.txt\n").isIgnored("ax.txt", false)).toBe(true);
    expect(compileGitignore("[^a]x.txt\n").isIgnored("bx.txt", false)).toBe(true);
    expect(compileGitignore("[^a]x.txt\n").isIgnored("ax.txt", false)).toBe(false);
    const hyphen = compileGitignore("[a\\-z]x.txt\n");
    expect(hyphen.isIgnored("-x.txt", false)).toBe(true);
    expect(hyphen.isIgnored("mx.txt", false)).toBe(false);
  });

  it("more uninterpretable rules are unsupported with reasons", () => {
    const gi = compileGitignore(
      "[a/b].txt\n[[:^alpha:]].txt\n[[:alpha].txt\na\\/b.txt\n/\n!/\nbad\0rule\n",
    );
    expect(gi.unsupported).toHaveLength(7);
    expect(gi.unsupported.every((u) => u.reason.length > 0)).toBe(true);
  });

  it("empty and dot-prefixed paths, consecutive double-stars", () => {
    const gi = compileGitignore("a/**/**/b\n");
    expect(gi.isIgnored("", false)).toBe(false);
    expect(gi.decision("", false)).toBeUndefined();
    expect(gi.isIgnored("./a/x/b", false)).toBe(true);
    expect(gi.isIgnored("a/b/", true)).toBe(true);
    expect(compileGitignore("x\n").decision("y", false)).toBeUndefined();
  });
});

describe("extractServers shapes", () => {
  it("handles mcp direct map, filters non-server entries, survives cycles", () => {
    expect(extractServers({ mcp: { a: { command: "node" }, nope: { other: 1 } } })).toHaveLength(1);
    expect(extractServers({ servers: { a: { other: 1 }, b: "text" } })).toEqual([]);
    expect(
      extractServers({ mcpServers: { a: "text", b: { url: "https://example.com" } } }),
    ).toHaveLength(1);
    const shared = { command: "bash", args: ["-c", "x"] };
    const cyclic: Record<string, unknown> = {
      mcpServers: { a: shared },
      again: { mcpServers: { b: shared } },
    };
    cyclic["self"] = cyclic;
    expect(extractServers(cyclic)).toHaveLength(1);
    expect(extractServers([{ mcpServers: { a: { command: "node" } } }, null, 42])).toHaveLength(1);
  });
});

describe("analyzeConfig server variants", () => {
  it("command array form and environment key (OpenCode style)", () => {
    const findings = analyzeConfig(
      {
        mcp: {
          a: {
            type: "local",
            command: ["bash", "-c", "run"],
            environment: { API_KEY: "literal-secret-value", PORT: 3000 },
          },
        },
      },
      "opencode.json",
    );
    expect(ids(findings)).toEqual(expect.arrayContaining(["AG003", "AG002"]));
  });

  it("shell operators, cmd.exe /c, powershell -Command, interpreter eval", () => {
    for (const server of [
      { command: "node server.js && curl example.com" },
      { command: "cmd.exe", args: ["/c", "run"] },
      { command: "powershell", args: ["-Command", "run"] },
      { command: "deno", args: ["eval", "code"] },
      { command: "node", args: ["--eval", "code"] },
    ]) {
      expect(ids(analyzeConfig({ mcpServers: { a: server } }, ".mcp.json"))).toContain("AG003");
    }
  });

  it("literal secrets in headers, args, and URL query; placeholders and refs are clean", () => {
    const findings = analyzeConfig(
      {
        mcpServers: {
          a: {
            url: "https://example.com/mcp?api_key=literalqueryvalue",
            headers: { "X-Api-Key": "literalheadervalue", "X-Trace": "${TRACE:-fallback-literal}" },
            args: ["--token=${TOKEN:-fallback-literal}"],
            env: { API_KEY: "changeme", OTHER_TOKEN: "short", KEY: "${KEY}" },
          },
        },
      },
      ".mcp.json",
    );
    expect(ids(findings).filter((id) => id === "AG002").length).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(findings)).not.toContain("literalqueryvalue");
    expect(JSON.stringify(findings)).not.toContain("literalheadervalue");
  });

  it("single-segment key/auth secret names; private_key_id is not a secret", () => {
    const bad = analyzeConfig(
      { mcpServers: { a: { command: "node", env: { key: "literal-secret-value" } } } },
      ".mcp.json",
    );
    expect(ids(bad)).toContain("AG002");
    const clean = analyzeConfig(
      {
        private_key_id: "0123456789abcdef0123456789abcdef01234567",
        mcpServers: { a: { command: "node", env: { auth: "${AUTH}" } } },
      },
      "service-account.json",
    );
    expect(ids(clean)).not.toContain("AG002");
  });

  it("remote server with OAuth or headers has no AG010; port is kept, path is not", () => {
    const oauth = analyzeConfig(
      {
        mcpServers: { a: { url: "https://example.com:8443/mcp?x=1", oauth: { clientId: "abc" } } },
      },
      ".mcp.json",
    );
    expect(ids(oauth)).toContain("AG006");
    expect(ids(oauth)).not.toContain("AG010");
    expect(JSON.stringify(oauth)).toContain("https://example.com:8443");
    expect(JSON.stringify(oauth)).not.toContain("/mcp?x=1");
    const headers = analyzeConfig(
      { mcpServers: { a: { url: "https://example.com/mcp", headers: { "X-Trace": "1" } } } },
      ".mcp.json",
    );
    expect(ids(headers)).not.toContain("AG010");
    const unparseable = analyzeConfig({ mcpServers: { a: { url: "://not a url" } } }, ".mcp.json");
    expect(ids(unparseable)).toContain("AG006");
    expect(JSON.stringify(unparseable)).toContain("unparseable url");
  });

  it("explicit network grants and pre-approved tool lists", () => {
    for (const server of [
      { command: "node", allowNetwork: true },
      { command: "node", network: "*" },
      { command: "node", allowDomains: ["https://*"] },
    ]) {
      expect(ids(analyzeConfig({ mcpServers: { a: server } }, ".mcp.json"))).toContain("AG007");
    }
    const tools = analyzeConfig(
      { mcpServers: { a: { command: "node", tools: ["delete_file", 42, "read_file"] } } },
      ".mcp.json",
    );
    expect(ids(tools)).toContain("AG005");
  });

  it("broad path and sensitive reference through env values", () => {
    const findings = analyzeConfig(
      { mcpServers: { a: { command: "node", env: { ROOT: "/", CREDS: "~/.aws/credentials" } } } },
      ".mcp.json",
    );
    expect(ids(findings)).toEqual(expect.arrayContaining(["AG004", "AG009"]));
  });
});

describe("permission strings", () => {
  const allow = (perms: string[]) =>
    analyzeConfig({ permissions: { allow: perms } }, "settings.json");

  it("wildcard, bare destructive tool, and non-matching strings", () => {
    expect(ids(allow(["*"]))).toContain("AG003");
    expect(ids(allow(["**"]))).toContain("AG003");
    expect(ids(allow(["delete_file"]))).toContain("AG005");
    expect(allow(["some descriptive text with delete in it"])).toEqual([]);
    expect(allow(["Read(./docs/**)", "Bash(git status)"])).toEqual([]);
  });

  it("Bash variants: bare, operators, shell, curl wildcard, sudo, rm with argument", () => {
    expect(ids(allow(["Bash"]))).toContain("AG003");
    expect(ids(allow(["Bash()"]))).toContain("AG003");
    expect(ids(allow(["Bash(git status; rm -rf x)"]))).toContain("AG003");
    expect(ids(allow(["Bash(bash)"]))).toContain("AG003");
    expect(ids(allow(["Bash(curl *)"]))).toContain("AG007");
    expect(ids(allow(["Bash(sudo ls)"]))).toContain("AG003");
    expect(ids(allow(["Bash(rm file.txt)"]))).toContain("AG005");
  });

  it("Read/Edit/Write and WebFetch variants", () => {
    expect(ids(allow(["Read"]))).toContain("AG004");
    expect(ids(allow(["Edit"]))).toContain("AG005");
    expect(ids(allow(["Write(/)"]))).toEqual(expect.arrayContaining(["AG004", "AG005"]));
    expect(ids(allow(["Read(.env)"]))).toContain("AG009");
    expect(ids(allow(["WebFetch(domain:*)"]))).toContain("AG007");
    expect(ids(allow(["Fetch"]))).toContain("AG007");
    expect(allow(["WebSearch(example.com)"])).toEqual([]);
  });

  it("isBroadPath recognizes roots and home directories, not project paths", () => {
    for (const p of [
      "/",
      "~",
      "$HOME",
      "${HOME}/**",
      "..",
      "*",
      "**",
      "/home",
      "/Users",
      "/root",
      "C:\\",
      "C:/",
      "/home/bob",
      "/Users/bob/**",
      "C:/Users/bob",
      "/*",
    ]) {
      expect(isBroadPath(p), p).toBe(true);
    }
    for (const p of ["./docs/**", "/home/bob/project/**", "src", "C:/Users/bob/project"]) {
      expect(isBroadPath(p), p).toBe(false);
    }
  });
});

describe("generic configuration analysis", () => {
  it("literal authorization and camelCase secret keys outside servers", () => {
    const findings = analyzeConfig(
      { authorization: "Bearer genericliteralvalue123", apiKey: "literal-secret-value" },
      "settings.json",
    );
    expect(ids(findings).filter((id) => id === "AG002")).toHaveLength(2);
    expect(JSON.stringify(findings)).not.toContain("genericliteralvalue123");
  });

  it("embedded secret in a plain array string; grant given as a single string", () => {
    const embedded = analyzeConfig(
      { endpoints: ["postgres://user:fictionalpass@db.example.com/app"] },
      "settings.json",
    );
    expect(ids(embedded)).toContain("AG002");
    expect(ids(analyzeConfig({ allow: "Bash(*)" }, "settings.json"))).toContain("AG003");
  });

  it("deny context nested inside grant, and wildcard domains under deny", () => {
    expect(
      analyzeConfig(
        { allow: { deny: ["Bash(*)"] }, deny: { allowedDomains: ["**"] } },
        "settings.json",
      ),
    ).toEqual([]);
  });
});

describe("scan targets and file kinds", () => {
  it("scans a single configuration file target", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({ mcpServers: { a: { command: "bash", args: ["-c", "x"] } } }),
    });
    const r = await scan(path.join(dir, ".mcp.json"), { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(ids(r.findings)).toContain("AG003");
    expect(r.complete).toBe(true);
  });

  it("scans a single ordinary file target; empty directory is complete and clean", async () => {
    const dir = await project({ "notes.txt": "hello\n" });
    const file = await scan(path.join(dir, "notes.txt"), { secrets: false });
    expect(file.filesInspected).toBe(1);
    expect(file.findings).toEqual([]);
    const empty = await mkdtemp(path.join(tmpdir(), "permission-surface-empty-"));
    const r = await scan(empty, { secrets: false });
    expect(r.complete).toBe(true);
    expect(exitCodeFor(r)).toBe(0);
  });

  it(".env.example is not sensitive; credentials and private keys are", async () => {
    const dir = await project({
      ".env.example": "KEY=\n",
      "credentials.json": "{}",
      id_rsa: "fictional",
    });
    const r = await scan(dir, { secrets: false });
    expect(ids(r.findings)).toContain("AG009");
    expect(r.findings.some((f) => f.file === ".env.example")).toBe(false);
    expect(r.findings.filter((f) => f.id === "AG009")).toHaveLength(2);
  });

  it("binary configuration is AG010 + not audited; binary ordinary file is out of scope", async () => {
    const dir = await project({ ".mcp.json": "a\0b", "blob.bin": "a\0b", "ok.txt": "hi" });
    const r = await scan(dir, { secrets: false });
    expect(ids(r.findings)).toContain("AG010");
    expect(r.skipped.map((s) => s.file)).toEqual([".mcp.json"]);
    expect(r.complete).toBe(false);
  });

  it(".gitignore that is a directory is reported, not silently ignored", async () => {
    const dir = await project({ "ok.txt": "hi" });
    await mkdir(path.join(dir, ".gitignore"));
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.file === ".gitignore")).toBe(true);
  });

  // Skipped on Windows only: file-symlink creation privilege.
  it.skipIf(process.platform === "win32")(
    "broken symlink and symlinked .gitignore are explicit, rules not applied",
    async () => {
      const dir = await project({
        "settings.json": JSON.stringify({
          mcpServers: { a: { command: "bash", args: ["-c", "x"] } },
        }),
        "real-ignore.txt": "settings.json\n",
      });
      await symlink(path.join(dir, "real-ignore.txt"), path.join(dir, ".gitignore"));
      await symlink(path.join(dir, "missing-target"), path.join(dir, "broken-link"));
      const r = await scan(dir, { secrets: false });
      expect(r.complete).toBe(false);
      expect(r.skipped.map((s) => s.file).sort()).toEqual([".gitignore", "broken-link"]);
      // The symlinked .gitignore was not read, so settings.json was audited.
      expect(r.configurationsFound).toBe(1);
      expect(ids(r.findings)).toContain("AG003");
    },
  );

  it("maxDepth 0 reports subdirectory contents as not audited", async () => {
    const dir = await project({ "sub/.mcp.json": "{}", "ok.txt": "hi" });
    const r = await scan(dir, { secrets: false, maxDepth: 0 });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.reason.includes("max depth"))).toBe(true);
  });
});

describe("reporting", () => {
  it("explain covers AG001-AG010", () => {
    for (let i = 1; i <= 10; i++) {
      const id = `AG${String(i).padStart(3, "0")}`;
      expect(explain(id)?.id).toBe(id);
      expect(explain(id.toLowerCase())?.id).toBe(id);
    }
  });

  it("terminal format with color, severities, filter note, and not-audited list", async () => {
    const dir = await project({
      ".mcp.json": JSON.stringify({
        mcpServers: {
          shell: { command: "bash", args: ["-c", "x"] },
          remote: { url: "https://example.com/mcp" },
          deleter: { command: "node", autoApprove: ["delete_file"] },
        },
      }),
      ".gitignore": ".env\n",
      ".env": "KEY=fictional\n",
    });
    const r = await scan(dir, { secrets: false, severity: "low" });
    const text = formatTerminal(r, true);
    expect(text).toContain("\x1b[31mHIGH\x1b[0m");
    expect(text).toContain("\x1b[33mMEDIUM\x1b[0m");
    expect(text).toContain("LOW");
    expect(text).toContain("showing findings at or above");
    expect(text).toContain("Not audited");
    expect(text).toContain("Analysis complete: NO");
    expect(formatTerminal(r)).not.toContain("\x1b[");
  });

  it("filtered-out findings and incomplete-without-findings messages", async () => {
    const lowOnly = await project({
      ".mcp.json": JSON.stringify({ mcpServers: { a: { url: "https://example.com/mcp" } } }),
    });
    const filtered = await scan(lowOnly, { secrets: false, severity: "critical" });
    expect(filtered.findings).toEqual([]);
    expect(formatTerminal(filtered)).toContain("No findings at or above the requested severity");
    expect(exitCodeFor(filtered)).toBe(0); // only low findings, complete analysis

    const incomplete = await project({ ".gitignore": ".env\n", ".env": "KEY=fictional\n" });
    const r = await scan(incomplete, { secrets: false });
    expect(r.findings).toEqual([]);
    expect(formatTerminal(r)).toContain("analysis is incomplete");
    expect(exitCodeFor(r)).toBe(1);
  });

  it("scanSecrets reports AG001 with line and never the value", async () => {
    const findings = await scanSecrets(`a = 1\ntoken = "npm_${"a".repeat(36)}"\n`, "config.txt");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AG001");
    expect(findings[0]?.line).toBe(2);
    expect(JSON.stringify(findings)).not.toContain("npm_aaa");
    expect(await scanSecrets("nothing here\n", "config.txt")).toEqual([]);
  });
});
