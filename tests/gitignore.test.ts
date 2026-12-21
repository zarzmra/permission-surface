import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { compileGitignore, exitCodeFor, parseGitignore, scan } from "../src/index.js";

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-gitignore-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content);
  }
  return dir;
}
const riskyConfig = JSON.stringify({
  mcpServers: { shell: { command: "bash", args: ["-c", "run"] } },
});

describe("gitignore pattern semantics (Git-faithful)", () => {
  it("pattern without slash matches the basename at any level", () => {
    const gi = compileGitignore("config\n");
    expect(gi.isIgnored("config", false)).toBe(true);
    expect(gi.isIgnored("config", true)).toBe(true);
    expect(gi.isIgnored("a/config", false)).toBe(true);
    expect(gi.isIgnored("a/b/config", true)).toBe(true);
    expect(gi.isIgnored("a/config/x.txt", false)).toBe(true); // under matched dir
    expect(gi.isIgnored("configx", false)).toBe(false);
    expect(gi.isIgnored("a/other.txt", false)).toBe(false);
  });

  it("leading slash anchors the pattern to the .gitignore directory", () => {
    const gi = compileGitignore("/config\n");
    expect(gi.isIgnored("config", false)).toBe(true);
    expect(gi.isIgnored("config/x.txt", false)).toBe(true);
    expect(gi.isIgnored("a/config", false)).toBe(false);
    expect(gi.isIgnored("a/config/x.txt", false)).toBe(false);
  });

  it("middle slash anchors the pattern; descendants of a match are ignored", () => {
    const gi = compileGitignore("doc/frotz\n");
    expect(gi.isIgnored("doc/frotz", false)).toBe(true);
    expect(gi.isIgnored("doc/frotz/nit", false)).toBe(true);
    expect(gi.isIgnored("a/doc/frotz", false)).toBe(false);
    expect(gi.isIgnored("doc/other", false)).toBe(false);
  });

  it("trailing slash matches directories only, at any level, with descendants", () => {
    const gi = compileGitignore("config/\n");
    expect(gi.isIgnored("config", false)).toBe(false);
    expect(gi.isIgnored("config", true)).toBe(true);
    expect(gi.isIgnored("a/config", true)).toBe(true);
    expect(gi.isIgnored("config/settings.json", false)).toBe(true);
    expect(gi.isIgnored("a/config/settings.json", false)).toBe(true);
    expect(gi.isIgnored("a/settings.json", false)).toBe(false);
  });

  it("anchored directory pattern only matches at the root", () => {
    const gi = compileGitignore("/config/\n");
    expect(gi.isIgnored("config", true)).toBe(true);
    expect(gi.isIgnored("a/config", true)).toBe(false);
    expect(gi.isIgnored("a/config/x.txt", false)).toBe(false);
  });

  it("* and ? never cross a slash; classes never match a slash", () => {
    const gi = compileGitignore("*.log\nfile?.txt\n[a-c]x.txt\n[!a-c]y.txt\n");
    expect(gi.isIgnored("a.log", false)).toBe(true);
    expect(gi.isIgnored("deep/nested/a.log", false)).toBe(true);
    expect(gi.isIgnored("a.log/b.txt", false)).toBe(true); // matched directory
    expect(gi.isIgnored("file1.txt", false)).toBe(true);
    expect(gi.isIgnored("file12.txt", false)).toBe(false);
    expect(gi.isIgnored("ax.txt", false)).toBe(true);
    expect(gi.isIgnored("dx.txt", false)).toBe(false);
    expect(gi.isIgnored("dy.txt", false)).toBe(true);
    expect(gi.isIgnored("ay.txt", false)).toBe(false);
    const anchored = compileGitignore("src/*.ts\n");
    expect(anchored.isIgnored("src/index.ts", false)).toBe(true);
    expect(anchored.isIgnored("src/deep/index.ts", false)).toBe(false);
    expect(anchored.isIgnored("lib/index.ts", false)).toBe(false);
  });

  it("double-star segments cross directories in leading, middle, trailing positions", () => {
    expect(compileGitignore("**/foo/bar\n").isIgnored("foo/bar", false)).toBe(true);
    expect(compileGitignore("**/foo/bar\n").isIgnored("a/b/foo/bar", false)).toBe(true);
    expect(compileGitignore("**/foo/bar\n").isIgnored("foo/x/bar", false)).toBe(false);
    const trailing = compileGitignore("abc/**\n");
    expect(trailing.isIgnored("abc/x.txt", false)).toBe(true);
    expect(trailing.isIgnored("abc/x/y.txt", false)).toBe(true);
    expect(trailing.isIgnored("abc", true)).toBe(false); // contents, not the dir itself
    const middle = compileGitignore("a/**/b\n");
    expect(middle.isIgnored("a/b", false)).toBe(true);
    expect(middle.isIgnored("a/x/b", false)).toBe(true);
    expect(middle.isIgnored("a/x/y/b", false)).toBe(true);
    expect(middle.isIgnored("a/x/y", false)).toBe(false);
    expect(compileGitignore("**\n").isIgnored("any/thing.txt", false)).toBe(true);
  });

  it("negations re-include, last matching pattern decides", () => {
    const gi = compileGitignore("*.log\n!keep.log\n");
    expect(gi.isIgnored("keep.log", false)).toBe(false);
    expect(gi.isIgnored("a/keep.log", false)).toBe(false);
    expect(gi.isIgnored("a/x.log", false)).toBe(true);
    const flipped = compileGitignore("!keep.log\n*.log\n");
    expect(flipped.isIgnored("keep.log", false)).toBe(true);
  });

  it("negation cannot re-include under an excluded parent directory (Git rule)", () => {
    const gi = compileGitignore("config/\n!config/keep.json\n");
    expect(gi.isIgnored("config/keep.json", false)).toBe(true);
    const contentsOnly = compileGitignore("config/*\n!config/keep.json\n");
    expect(contentsOnly.isIgnored("config/keep.json", false)).toBe(false);
    expect(contentsOnly.isIgnored("config/other.json", false)).toBe(true);
    const star = compileGitignore("*\n!config/\n!config/keep.json\n");
    expect(star.isIgnored("config", true)).toBe(false);
    expect(star.isIgnored("config/keep.json", false)).toBe(false);
    expect(star.isIgnored("config/other.json", false)).toBe(true);
    expect(star.isIgnored("top.txt", false)).toBe(true);
  });

  it("comments, blank lines, escapes, trailing spaces, and CRLF", () => {
    const gi = compileGitignore("# comment\r\n\r\n\\#hash\r\n\\!bang\r\ntrail.txt   \r\n");
    expect(gi.unsupported).toEqual([]);
    expect(gi.isIgnored("#hash", false)).toBe(true);
    expect(gi.isIgnored("!bang", false)).toBe(true);
    expect(gi.isIgnored("hash", false)).toBe(false);
    expect(gi.isIgnored("trail.txt", false)).toBe(true);
    expect(gi.isIgnored("# comment", false)).toBe(false);
    const escapedSpace = compileGitignore("name\\ \n");
    expect(escapedSpace.isIgnored("name ", false)).toBe(true);
    expect(escapedSpace.isIgnored("name", false)).toBe(false);
    const leadingSpace = compileGitignore(" spaced.txt\n");
    expect(leadingSpace.isIgnored(" spaced.txt", false)).toBe(true);
    expect(leadingSpace.isIgnored("spaced.txt", false)).toBe(false);
  });

  it("POSIX character classes work", () => {
    const gi = compileGitignore("[[:alpha:]][[:digit:]].txt\n");
    expect(gi.isIgnored("a1.txt", false)).toBe(true);
    expect(gi.isIgnored("11.txt", false)).toBe(false);
    expect(gi.isIgnored("ab.txt", false)).toBe(false);
  });

  it("uninterpretable rules are reported as unsupported, never applied silently", () => {
    const gi = compileGitignore(
      "[unterminated\n[z-a].txt\ntrailing\\\n!\na//b\n./x.txt\n[[:bogus:]].txt\nok.txt\n",
    );
    expect(gi.unsupported.map((u) => u.line)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(gi.isIgnored("ok.txt", false)).toBe(true);
    expect(gi.isIgnored("x.txt", false)).toBe(false);
  });

  it("parseGitignore compatibility wrapper keeps negation order", () => {
    const matchers = parseGitignore("*.log\n!keep.log\nbuild/\n");
    expect(matchers.some((m) => m("a/x.log", false))).toBe(true);
    expect(matchers.some((m) => m("a/keep.log", false))).toBe(false);
    expect(matchers.some((m) => m("build", true))).toBe(true);
    expect(matchers.some((m) => m("build", false))).toBe(false);
  });
});

describe("gitignore in scan: sensitive/config files never disappear", () => {
  it("homonymous config files: bare name ignores root and nested copies", async () => {
    const dir = await project({
      ".gitignore": "settings.json\n",
      "settings.json": riskyConfig,
      "sub/settings.json": riskyConfig,
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(0);
    expect(r.complete).toBe(false);
    expect(r.skipped.map((s) => s.file).sort()).toEqual(["settings.json", "sub/settings.json"]);
    expect(exitCodeFor(r)).toBe(1);
  });

  it("anchored /settings.json ignores only the root copy; nested is audited", async () => {
    const dir = await project({
      ".gitignore": "/settings.json\n",
      "settings.json": riskyConfig,
      "sub/settings.json": riskyConfig,
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(r.findings.map((f) => f.id)).toContain("AG003");
    expect(r.skipped.map((s) => s.file)).toEqual(["settings.json"]);
    expect(r.complete).toBe(false);
  });

  it("config/ directory: config and secret inside are skipped, ordinary files are silent", async () => {
    const dir = await project({
      ".gitignore": "config/\n",
      "config/settings.json": riskyConfig,
      "config/.env": "KEY=fictional\n",
      "config/notes.txt": "ordinary",
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.map((s) => s.file).sort()).toEqual(["config/.env", "config/settings.json"]);
    expect(r.skipped.every((s) => s.reason.includes("gitignored directory"))).toBe(true);
    expect(r.findings).toEqual([]);
    expect(exitCodeFor(r)).toBe(1);
  });

  it("ordinary files under a gitignored directory stay out of scope and complete", async () => {
    const dir = await project({
      ".gitignore": "build-output/\n*.log\n",
      "build-output/bundle.txt": "ordinary",
      "app.log": "ordinary",
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(true);
    expect(r.skipped).toEqual([]);
    expect(exitCodeFor(r)).toBe(0);
  });

  it("negated config file is re-included and audited", async () => {
    const dir = await project({
      ".gitignore": "*.json\n!settings.json\n",
      "settings.json": riskyConfig,
      "other.json": riskyConfig,
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(r.findings.map((f) => f.id)).toContain("AG003");
    expect(r.complete).toBe(true);
  });

  it("negation under an excluded directory does not re-include (still skipped)", async () => {
    const dir = await project({
      ".gitignore": "config/\n!config/settings.json\n",
      "config/settings.json": riskyConfig,
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(0);
    expect(r.complete).toBe(false);
    expect(r.skipped.map((s) => s.file)).toEqual(["config/settings.json"]);
  });

  it("contents pattern plus negation re-includes the named config", async () => {
    const dir = await project({
      ".gitignore": "config/*\n!config/settings.json\n",
      "config/settings.json": riskyConfig,
      "config/other.txt": "ordinary",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(r.findings.map((f) => f.id)).toContain("AG003");
    expect(r.complete).toBe(true);
  });

  it("gitignored secret via wildcard is skipped with complete:false", async () => {
    const dir = await project({
      ".gitignore": "*.pem\n",
      "keys/server.pem": "fictional",
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.map((s) => s.file)).toEqual(["keys/server.pem"]);
    expect(exitCodeFor(r)).toBe(1);
  });

  it("nested .gitignore applies relative to its directory and overrides the root", async () => {
    const dir = await project({
      ".gitignore": "*.json\n",
      "sub/.gitignore": "!settings.json\n",
      "settings.json": riskyConfig,
      "sub/settings.json": riskyConfig,
      "sub/other.json": riskyConfig,
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(1);
    expect(r.findings.map((f) => f.file)).toEqual(["sub/settings.json"]);
    expect(r.skipped.map((s) => s.file)).toEqual(["settings.json"]);
    expect(r.complete).toBe(false);
  });

  it("nested .gitignore anchored pattern does not leak to the root", async () => {
    const dir = await project({
      "sub/.gitignore": "/settings.json\n",
      "settings.json": riskyConfig,
      "sub/settings.json": riskyConfig,
      "sub/deep/settings.json": riskyConfig,
    });
    const r = await scan(dir, { secrets: false });
    expect(r.configurationsFound).toBe(2);
    expect(r.skipped.map((s) => s.file)).toEqual(["sub/settings.json"]);
  });

  it("unsupported .gitignore rule forces incomplete analysis; files still audited", async () => {
    const dir = await project({
      ".gitignore": "[unterminated\n",
      ".env": "KEY=fictional\n",
      "ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.some((s) => s.file === ".gitignore" && s.reason.includes("unsupported"))).toBe(
      true,
    );
    // The uninterpretable rule was not applied, so .env was still audited.
    expect(r.findings.map((f) => f.id)).toContain("AG009");
    expect(exitCodeFor(r)).toBe(1);
  });

  it("unsupported rule in a nested .gitignore is reported with its path", async () => {
    const dir = await project({
      "sub/.gitignore": "a//b\n",
      "sub/ok.txt": "hi",
    });
    const r = await scan(dir, { secrets: false });
    expect(r.complete).toBe(false);
    expect(r.skipped.map((s) => s.file)).toEqual(["sub/.gitignore"]);
  });
});
