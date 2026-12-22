// Regression tests for the second security review. Each case was reported as
// a clean, complete audit (or hung, or broke the report) before the fix.
// Every credential in this file is fictional.
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  compileGitignore,
  exitCodeFor,
  formatTerminal,
  isBroadPath,
  scan,
  type ScanResult,
} from "../src/index.js";

const LITERAL = "Zq81opaquevalue99";

async function scanFiles(files: Record<string, unknown>): Promise<ScanResult> {
  const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-"));
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(dir, name);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(
      file,
      typeof content === "string" || Buffer.isBuffer(content) ? content : JSON.stringify(content),
    );
  }
  return scan(dir);
}
const ids = (r: ScanResult) => [...new Set(r.findings.map((f) => f.id))].sort();
const scanPermission = (...allow: string[]) =>
  scanFiles({ ".claude/settings.json": { permissions: { allow } } });
const scanServer = (server: Record<string, unknown>, file = ".mcp.json") =>
  scanFiles({ [file]: { mcpServers: { a: server } } });

describe("Claude Code prefix permissions: Bash(command:*)", () => {
  it.each([
    ["Bash(rm:*)", "AG005"],
    ["Bash(rm -rf:*)", "AG005"],
    ["Bash(bash:*)", "AG003"],
    ["Bash(python3:*)", "AG003"],
    ["Bash(python3.12:*)", "AG003"],
    ["Bash(sudo:*)", "AG003"],
    ["Bash(:*)", "AG003"],
    ["Bash(curl:*)", "AG007"],
  ])("%s raises %s", async (permission, id) => {
    expect(ids(await scanPermission(permission))).toEqual([id]);
  });
  it("keeps scoped prefixes clean", async () => {
    const r = await scanPermission("Bash(git status:*)", "Bash(npm run test:*)");
    expect(r.findings).toEqual([]);
    expect(exitCodeFor(r)).toBe(0);
  });
  it("still treats the same strings under deny as not granted", async () => {
    const r = await scanFiles({
      ".claude/settings.json": { permissions: { deny: ["Bash(rm:*)", "Bash(sudo:*)"] } },
    });
    expect(r.findings).toEqual([]);
  });
});

describe("Claude Code settings that widen every permission", () => {
  it("flags bypassPermissions, broad additionalDirectories and blanket server approval", async () => {
    const r = await scanFiles({
      ".claude/settings.json": {
        enableAllProjectMcpServers: true,
        permissions: { defaultMode: "bypassPermissions", additionalDirectories: ["/", "../docs"] },
      },
    });
    expect(ids(r)).toEqual(["AG003", "AG004", "AG008"]);
    expect(r.findings.filter((f) => f.id === "AG004")).toHaveLength(1);
    expect(exitCodeFor(r)).toBe(1);
  });
  it("accepts the restrictive values", async () => {
    const r = await scanFiles({
      ".claude/settings.json": {
        enableAllProjectMcpServers: false,
        permissions: { defaultMode: "plan", additionalDirectories: ["../docs"] },
      },
    });
    expect(r.findings).toEqual([]);
  });
});

describe("literal secrets outside env and headers", () => {
  it.each([
    [["--api-key", LITERAL]],
    [[`--api-key=${LITERAL}`]],
    [["-e", `API_TOKEN=${LITERAL}`]],
    [["mcp-remote", "https://x.example", "--header", `Authorization: Bearer ${LITERAL}`]],
    [["--header", `X-Api-Key: ${LITERAL}`]],
  ])("flags args %j without printing the value", async (args) => {
    const r = await scanServer({ command: "npx", args });
    expect(ids(r)).toContain("AG002");
    expect(JSON.stringify(r)).not.toContain(LITERAL);
    expect(formatTerminal(r)).not.toContain(LITERAL);
  });
  it.each([
    [["--api-key", "${API_KEY}"]],
    [["--header", "Authorization: Bearer ${TOKEN}"]],
    [["--header", "Authorization:${AUTH_HEADER}"]],
    [["--key", "./certs/server.pub"]],
    [["--token-limit", "100000000"]],
    [["--secret-name", "production-database"]],
    [["--api-key", "--verbose-output"]],
    [["-y", "@scope/token-server"]],
  ])("does not flag args %j", async (args) => {
    expect(ids(await scanServer({ command: "npx", args }))).not.toContain("AG002");
  });
  it("flags nested literals such as oauth.clientSecret", async () => {
    const r = await scanServer({
      url: "https://x.example/mcp",
      oauth: { clientId: "public", clientSecret: LITERAL },
    });
    const hit = r.findings.find((f) => f.id === "AG002");
    expect(hit?.server).toBe("a");
    expect(JSON.stringify(r)).not.toContain(LITERAL);
  });
});

describe("shells and interpreters behind other spellings", () => {
  it.each([
    [{ command: "C:\\Git\\bin\\bash.exe", args: ["-c", "x"] }],
    [{ command: "/usr/bin/python3.12", args: ["-c", "x"] }],
    [{ command: "env", args: ["bash", "-c", "x"] }],
    [{ command: "/usr/bin/env", args: ["-i", "A=1", "sh", "-c", "x"] }],
    [{ command: "bash -c 'x'" }],
  ])("flags %j", async (server) => {
    expect(ids(await scanServer(server))).toEqual(["AG003"]);
  });
  it.each([
    [{ command: "python3.12", args: ["server.py"] }],
    [{ command: "env", args: ["A=1", "node", "server.js"] }],
  ])("does not flag %j", async (server) => {
    expect(ids(await scanServer(server))).toEqual([]);
  });
});

describe("incomplete analysis is never reported as clean", () => {
  it("Gemini: httpUrl and trust are read, other permission settings are not audited", async () => {
    const server = { httpUrl: "http://x.example/mcp", trust: true };
    const r = await scanServer(server, ".gemini/settings.json");
    expect(ids(r)).toEqual(["AG005", "AG006", "AG010"]);
    const other = await scanFiles({ ".gemini/settings.json": { tools: { core: ["x"] } } });
    expect(other.complete).toBe(false);
    expect(exitCodeFor(other)).toBe(1);
  });
  it("OpenCode permission settings are listed as not audited", async () => {
    const r = await scanFiles({ "opencode.json": { permission: { bash: "allow" } } });
    expect(r.complete).toBe(false);
    expect(r.skipped[0]?.reason).toContain("OpenCode permission");
    expect(exitCodeFor(r)).toBe(1);
    const nested = await scanFiles({
      "opencode.json": { agent: { build: { permission: { edit: "allow" } } } },
    });
    expect(nested.complete).toBe(false);
    const model = await scanFiles({ "opencode.json": { agent: { build: { model: "m" } } } });
    expect(model.complete).toBe(true);
  });
  it("reads UTF-16 text with a byte order mark (Windows PowerShell output)", async () => {
    const token = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hI6";
    const r = await scanFiles({ "notes.txt": Buffer.from(`\uFEFFkey ${token}`, "utf16le") });
    expect(ids(r)).toEqual(["AG001"]);
  });
  it("parses a JSON configuration that starts with a byte order mark", async () => {
    const config = { mcpServers: { a: { command: "bash", args: ["-c", "x"] } } };
    const r = await scanFiles({ ".mcp.json": `\uFEFF${JSON.stringify(config)}` });
    expect(ids(r)).toEqual(["AG003"]);
    expect(r.complete).toBe(true);
  });
});

describe("false positives", () => {
  it("does not parse Cursor rule files as JSON configuration", async () => {
    const r = await scanFiles({ ".cursor/rules/style.mdc": "---\ndescription: x\n---\nText" });
    expect(r.findings).toEqual([]);
    expect(exitCodeFor(r)).toBe(0);
  });
  it("still reads .cursor/mcp.json", async () => {
    const r = await scanServer({ command: "bash", args: ["-c", "x"] }, ".cursor/mcp.json");
    expect(ids(r)).toEqual(["AG003"]);
  });
  it("isBroadPath keeps scoped paths clean", () => {
    expect(isBroadPath("/home/user/project/**")).toBe(false);
  });
});

describe("untrusted repositories cannot break the scanner or its report", () => {
  it("control characters in names cannot forge or clear terminal output", async () => {
    const name = "x\u001b[2J\r\nSummary\n  High: 0\u202e";
    const r = await scanFiles({
      ".mcp.json": { mcpServers: { [name]: { command: "bash", args: ["-c", "x"] } } },
    });
    const text = formatTerminal(r);
    // eslint-disable-next-line no-control-regex -- matching control characters is the point
    expect(text).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u202e]/);
    expect(text.split("\n").filter((line) => line === "Summary")).toHaveLength(1);
  });
  it("a hostile .gitignore pattern does not cause catastrophic backtracking", () => {
    const start = Date.now();
    const compiled = compileGitignore(`${"*a".repeat(20)}*b\n`);
    expect(compiled.decision("a".repeat(250), false)).toBeUndefined();
    expect(compiled.decision(`${"a".repeat(250)}b`, false)).toBe(true);
    expect(Date.now() - start).toBeLessThan(2000);
  });
  it.each([
    ["a*b*c", "aXbXbYc", true],
    ["*.min.*.js", "x.min.min.y.js", true],
    ["*ab", "aab", true],
    ["*a?c", "abcaxc", true],
    ["*[0-9]*x", "a1b2x", true],
    ["a*b*c", "abX", undefined],
    ["a**b", "axxb", true],
    ["*", "x", true],
  ])("glob %s on %s stays %s", (pattern, name, expected) => {
    expect(compileGitignore(pattern).decision(name, false)).toBe(expected);
  });
});
