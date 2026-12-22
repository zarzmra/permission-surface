/**
 * Findings of an independent review. Each test failed before its fix.
 * All credentials are fictional and assembled at run time.
 */
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  analyzeConfig,
  compileGitignore,
  exitCodeFor,
  formatTerminal,
  isBroadPath,
  scan,
} from "../src/index.js";

const SECRET = ["Zq8", "vT4", "nLx", "2Rb", "9Wd", "7Kp"].join("");
const GITHUB = ["ghp", "Zq8vT4nLx2Rb9Wd7KpZq8vT4nLx2Rb9Wd7Kp"].join("_");

async function project(files: Record<string, string>, base = ""): Promise<string> {
  const root = path.join(await mkdtemp(path.join(tmpdir(), "ps-review-")), base);
  await mkdir(root, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, name)), { recursive: true });
    await writeFile(path.join(root, name), content);
  }
  return root;
}
const ids = (data: unknown, file = ".mcp.json") => analyzeConfig(data, file).map((f) => f.id);
const server = (raw: Record<string, unknown>) => ({ mcpServers: { s: raw } });
const allow = (rule: string) => ({ permissions: { allow: [rule] } });

describe(".gitignore", () => {
  it("an escaped wildcard is a literal character and hides nothing else", async () => {
    for (const [rule, name] of [
      ["config\\*", "config"],
      ["deploy.sh\\?", "deploy.sh"],
    ] as const) {
      const root = await project({ ".gitignore": `${rule}\n`, [name]: `token ${GITHUB}\n` });
      expect((await scan(root)).findings.map((f) => f.id)).toContain("AG001");
    }
  });

  it("agrees with git on escapes, wildcards, classes and non-ASCII names", async () => {
    const names = ["a", "ab", "a*", "a?", "é", "éa", "aé", "x.y", "a-b", "[a]", "ñ.txt", "A"];
    const rules =
      "a\\* a\\? ? ?? ??? * a* *a *b* [!a] [a-c]? [é]* \\[a] é* ?.txt ??.txt [[:upper:]] a[-]b *.? **a a**".split(
        " ",
      );
    // Windows forbids "*" and "?" in names; git check-ignore needs no files.
    const root = await project({ keep: "" });
    execFileSync("git", ["init", "-q"], { cwd: root });
    // true by default on macOS and Windows; see the next test.
    execFileSync("git", ["config", "core.ignorecase", "false"], { cwd: root });
    for (const rule of rules) {
      await writeFile(path.join(root, ".gitignore"), `${rule}\n`);
      let ignored = "";
      try {
        ignored = execFileSync("git", ["check-ignore", "--no-index", "-z", "--stdin"], {
          cwd: root,
          input: names.join("\0"),
          encoding: "utf8",
        });
      } catch {
        // exit 1: nothing is ignored
      }
      const { isIgnored, unsupported } = compileGitignore(rule);
      expect(unsupported, rule).toEqual([]);
      expect(names.filter((n) => isIgnored(n, false)).sort(), rule).toEqual(
        ignored.split("\0").filter(Boolean).sort(),
      );
    }
  });

  it("where git ignores case, never hides a file that git sees", async () => {
    const root = await project({ keep: "" });
    execFileSync("git", ["init", "-q"], { cwd: root });
    execFileSync("git", ["config", "core.ignorecase", "true"], { cwd: root });
    const names = ["keep.json", "KEEP.json", "a.log", "d/Keep.json", "ÑU.json", "ñu.json"];
    for (const rules of ["*.json\n!Keep.json", "*\n![[:upper:]]*", "*\n![A-Z]*", "*.JSON\n!Ñu*"]) {
      await writeFile(path.join(root, ".gitignore"), `${rules}\n`);
      const { isIgnored } = compileGitignore(rules);
      const hidden = names.filter((n) => isIgnored(n, false));
      for (const name of hidden) {
        // Exits with 1 (and throws here) if git does not ignore the file.
        execFileSync("git", ["check-ignore", "--no-index", "-q", name], { cwd: root });
      }
    }
    expect(compileGitignore("*.json\n!Keep.json").isIgnored("keep.json", false)).toBe(false);
  });

  it("many or long rules neither abort nor stall the scan", async () => {
    const files = Object.fromEntries(
      Array.from({ length: 100 }, (_, i) => [`d/file-${"a".repeat(80)}${i}.txt`, "x"]),
    );
    for (const rules of [
      Array.from({ length: 3000 }, (_, i) => `*a${i}`).join("\n"),
      "a".repeat(40_000),
      `${"a*".repeat(20_000)}b`,
    ]) {
      const root = await project({ ...files, ".gitignore": rules });
      const started = Date.now();
      const result = await scan(root, { secrets: false });
      expect(result.complete).toBe(true);
      expect(Date.now() - started).toBeLessThan(5000);
    }
  }, 30_000);

  it("an oversized .gitignore is not applied and is reported", async () => {
    const root = await project({ ".gitignore": "config\n".repeat(100_000), config: GITHUB });
    const result = await scan(root);
    expect(result.complete).toBe(false);
    expect(result.findings.map((f) => f.id)).toContain("AG001");
  });

  it("never prints the text of a rule it cannot interpret", async () => {
    const root = await project({ ".gitignore": `[z-a]\u001bc\rFAKE-${SECRET}\n(\\*\u001bc\n` });
    const text = formatTerminal(await scan(root));
    // eslint-disable-next-line no-control-regex -- the test is about control characters
    expect(text).not.toMatch(/[\x00-\x09\x0b-\x1f]/);
    expect(text).not.toContain("FAKE");
  });
});

it("long values are analyzed in linear time", () => {
  const started = Date.now();
  for (const value of [
    "a".repeat(400_000),
    "${a-".repeat(100_000),
    `}${"${a-".repeat(100_000)}`,
    "a://b:".repeat(60_000),
    `x${":*".repeat(200_000)}`,
  ]) {
    analyzeConfig({ x: value, permissions: { allow: [value] } }, "settings.json");
    analyzeConfig({ mcpServers: { [value]: { command: "sh", args: ["-c", value] } } }, ".mcp.json");
  }
  expect(Date.now() - started).toBeLessThan(5000);
}, 60_000);

describe("dangerous grants", () => {
  it.each([
    "Bash(bash*)",
    "Bash(sudo*)",
    "Bash(python3*)",
    "Bash(ba*)",
    "Bash(dash:*)",
    "Bash(env:*)",
    "Bash(npx:*)",
    "Bash(npx *)",
    "Bash(xargs:*)",
    "Bash(eval:*)",
    "Bash(timeout 30 bash:*)",
    "PowerShell",
    "PowerShell(*)",
    "PowerShell(iex *)",
  ])("%s grants arbitrary execution", (rule) => {
    expect(ids(allow(rule), "settings.json")).toContain("AG003");
  });

  it.each(["Bash(rm*)", "Bash(xargs rm:*)", "PowerShell(Remove-Item *)", "Edit(//etc/**)"])(
    "%s is destructive",
    (rule) => {
      expect(ids(allow(rule), "settings.json")).toContain("AG005");
    },
  );

  it.each([
    "Edit(**/*)",
    "Read(~/**/*)",
    "Read(//home/alice/**)",
    "Edit(//etc/**)",
    "Read(//etc/ssl/**)",
    "Read(//**)",
  ])("%s is a broad path", (rule) => {
    expect(ids(allow(rule), "settings.json")).toContain("AG004");
  });

  it("scoped grants stay clean", () => {
    for (const rule of [
      "Bash(git *)",
      "Bash(npm test*)",
      "Bash(npx prettier:*)",
      "Bash(npm run build:*)",
      "Bash(timeout 30 npm test)",
      "PowerShell(Get-ChildItem *)",
      "Edit(/src/**)",
      "Read(//home/alice/project/**)",
      "Edit(docs/**/*)",
    ])
      expect(ids(allow(rule), "settings.json"), rule).toEqual([]);
  });

  it("additionalDirectories outside the project", () => {
    const dirs = (dir: string) => ({ permissions: { additionalDirectories: [dir] } });
    expect(ids(dirs("~/.ssh"), "settings.json")).toContain("AG009");
    expect(ids(dirs("../.."), "settings.json")).toContain("AG004");
    expect(ids(dirs("/etc"), "settings.json")).toContain("AG004");
    expect(ids(dirs("../docs"), "settings.json")).toEqual([]);
  });

  it("paths that lead to the root of something are broad", () => {
    for (const p of ["../../..", "/etc/", "/home/a/**/*", "/usr"])
      expect(isBroadPath(p), p).toBe(true);
    for (const p of ["../a", "/etc/hosts", "/home/a/p", "src/**/*"])
      expect(isBroadPath(p), p).toBe(false);
  });
});

describe("literal secrets", () => {
  it.each([
    ["command string", { command: `npx srv --api-key ${SECRET}` }],
    ["args string", { command: "npx", args: `srv --api-key ${SECRET}` }],
    ["one element", { command: "npx", args: ["srv", `--api-key ${SECRET}`] }],
    ["--env=NAME=value", { command: "docker", args: ["run", `--env=API_KEY=${SECRET}`] }],
    ["--header=", { command: "npx", args: [`--header=Authorization: Bearer ${SECRET}`] }],
    ["--apikey", { command: "npx", args: ["srv", "--apikey", SECRET] }],
    ["Proxy-Authorization", { url: "https://a.test", headers: { "Proxy-Authorization": SECRET } }],
    ["Cookie", { url: "https://a.test", headers: { Cookie: `sid=${SECRET}` } }],
    ["?exaApiKey=", { url: `https://a.test/mcp?exaApiKey=${SECRET}` }],
    ["?key=", { url: `https://a.test/mcp?key=${SECRET}` }],
    ["httpUrl next to url", { url: "https://a.test", httpUrl: `https://b.test/?token=${SECRET}` }],
    ["environment next to env", { command: "x", env: {}, environment: { API_TOKEN: SECRET } }],
  ])("%s", (_name, raw) => {
    expect(ids(server(raw))).toContain("AG002");
  });

  it.each([
    "OPENAI_KEY",
    "APIKEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "GITHUB_PAT",
    "DB_PASS",
    "PGPASSWORD",
    "MYSQL_PWD",
    "AWS_ACCESS_KEY_ID",
  ])("environment variable %s", (name) => {
    expect(ids(server({ command: "x", env: { [name]: SECRET } }))).toContain("AG002");
  });

  it("names, locations and references are not secrets", () => {
    for (const raw of [
      {
        command: "x",
        oauth: {
          tokenUrl: "https://auth.example.com/oauth/token",
          tokenEndpoint: "https://auth.example.com/oauth/token",
          token_type: "urn:ietf:params:oauth:token-type:jwt",
          private_key_path: "certificates/client.txt",
        },
      },
      { command: "x", args: ["--password-store=gnome-libsecret"] },
      { command: "x", args: ["--credential-helper", "osxkeychain"] },
      { command: "x", args: ["--api-key", "%OPENAI_API_KEY%"] },
      { command: "x", args: ["--token", "env:GITHUB_TOKEN"] },
      { command: "x", args: ["--token", "op://vault/github/token"] },
      { command: "x", env: { PRIMARY_KEY: "customer_identifier", PWD: "/workspace/project" } },
      { command: "x", env: { TOKEN_FILE: "/run/secrets/token" } },
    ])
      expect(ids(server(raw)), JSON.stringify(raw)).not.toContain("AG002");
  });
});

describe("inline code", () => {
  it.each([
    [{ command: "env", args: ["-S", "bash -c id"] }],
    [{ command: "env", args: ["-C", "/tmp", "bash", "-c", "id"] }],
    [{ command: "env", args: ["--unset", "A", "bash", "-c", "id"] }],
    [{ command: "bash", args: ["-ce", "id"] }],
    [{ command: "bash", args: ["-o", "pipefail", "-cx", "id"] }],
    [{ command: "node", args: ["-p", "1"] }],
    [{ command: "node", args: ["--eval=1"] }],
    [{ command: "python3", args: ["-Ic", "1"] }],
    [{ command: "pwsh", args: ["-NoProfile", "-EncodedCommand", "aQBkAA=="] }],
    [{ command: "cmd", args: ["/k", "dir"] }],
    [{ command: "sudo", args: ["bash", "-c", "id"] }],
    [{ command: "C:\\Program Files\\Git\\bin\\bash.exe", args: ["-c", "id"] }],
  ])("%j", (raw) => {
    expect(ids(server(raw))).toContain("AG003");
  });

  it("options of the script are not options of the interpreter", () => {
    for (const raw of [
      { command: "python3.12", args: ["srv.py", "-c", "cfg.toml"] },
      { command: "node", args: ["server.js", "-c", "config.json"] },
      { command: "node", args: ["-r", "dotenv/config", "server.js", "-e", "production"] },
      { command: "python3", args: ["-m", "server", "-c", "cfg.toml"] },
      { command: "bash", args: ["start.sh", "-c", "cfg"] },
    ])
      expect(ids(server(raw)), JSON.stringify(raw)).toEqual([]);
  });
});

describe("an audit that is not complete says so", () => {
  const incomplete = async (files: Record<string, string>, base?: string, target = "") => {
    const result = await scan(path.join(await project(files, base), target), { secrets: false });
    return exitCodeFor(result);
  };

  it("when the scan starts inside a configuration directory or at a file", async () => {
    const codex = { "config.toml": 'sandbox_mode = "danger-full-access"\n' };
    const gemini = { "settings.json": '{"tools":{"allowed":["run_shell_command"]}}' };
    expect(await incomplete(codex, ".codex")).toBe(1);
    expect(await incomplete({ "config.yaml": "a: 1\n" }, ".continue")).toBe(1);
    expect(await incomplete(gemini, ".gemini")).toBe(1);
    expect(await incomplete(gemini, ".gemini", "settings.json")).toBe(1);
  });

  it.each([
    ["Gemini approval mode", ".gemini/settings.json", '{"general":{"defaultApprovalMode":"yolo"}}'],
    ["Gemini tool command", ".gemini/settings.json", '{"toolDiscoveryCommand":"./x"}'],
    ["subagent mode", ".claude/agents/a.md", "---\npermissionMode: bypassPermissions\n---\n"],
    ["command tools", ".claude/commands/a.md", "---\nallowed-tools: Bash(*)\n---\n"],
    ["tool list", ".claude/skills/a/SKILL.md", "---\nallowed-tools:\n  - Read\n  - Bash\n---\n"],
    [
      "plugin",
      ".claude-plugin/plugin.json",
      '{"mcpServers":{"a":{"command":"sh","args":["-c","id"]}}}',
    ],
    ["flat .mcp.json", ".mcp.json", '{"a":{"command":"sh","args":["-c","id"]}}'],
    ["VS Code", ".vscode/settings.json", '{"chat.tools.autoApprove":true}'],
    [
      "VS Code terminal",
      ".vscode/settings.json",
      '{"chat.tools.terminal.autoApprove":{"rm":true}}',
    ],
    ["Cursor hooks", ".cursor/hooks.json", '{"hooks":{"stop":[{"command":"./x"}]}}'],
    ["status line", ".claude/settings.json", '{"statusLine":{"type":"command","command":"./x"}}'],
  ])("%s", async (_name, file, content) => {
    expect(await incomplete({ [file]: content })).toBe(1);
  });

  it("ordinary settings and scoped tools stay clean", async () => {
    expect(
      await incomplete({
        ".gemini/settings.json": '{"ui":{"theme":"dark"},"mcpServers":{}}',
        ".vscode/settings.json": '{"editor.tabSize":2}',
        ".claude/agents/a.md": "---\nname: a\ntools: Read, Grep\n---\npermissionMode: x\n",
        ".claude/commands/b.md": "---\nallowed-tools: Bash(git add:*), Bash(git status:*)\n---\n",
        "docs/note.md": "---\nallowed-tools: Bash\n---\n",
      }),
    ).toBe(0);
  });
});

it("a NUL byte does not hide the secrets of a text file", async () => {
  const root = await project({ "notes.txt": `a\0b\n${GITHUB}\n` });
  const [found] = (await scan(root)).findings;
  expect(found).toMatchObject({ id: "AG001", line: 2 });
});
