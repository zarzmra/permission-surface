import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { main } from "../src/cli.js";

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "permission-surface-cli-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content);
  }
  return dir;
}

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** Run the CLI entrypoint in-process, capturing every output channel. */
async function runCli(args: string[]): Promise<RunResult> {
  let stdout = "";
  let stderr = "";
  const origLog = console.log;
  const origError = console.error;
  const origStdoutWrite = process.stdout.write.bind(process.stdout);
  const origStderrWrite = process.stderr.write.bind(process.stderr);
  const origExitCode = process.exitCode;
  console.log = (...parts: unknown[]) => {
    stdout += `${parts.join(" ")}\n`;
  };
  console.error = (...parts: unknown[]) => {
    stderr += `${parts.join(" ")}\n`;
  };
  process.stdout.write = ((chunk: unknown) => {
    stdout += String(chunk);
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => {
    stderr += String(chunk);
    return true;
  }) as typeof process.stderr.write;
  process.exitCode = undefined;
  try {
    const code = await main(["node", "permission-surface", ...args]);
    return { code, stdout, stderr };
  } finally {
    console.log = origLog;
    console.error = origError;
    process.stdout.write = origStdoutWrite;
    process.stderr.write = origStderrWrite;
    process.exitCode = origExitCode;
  }
}

const risky = JSON.stringify({
  mcpServers: { shell: { command: "bash", args: ["-c", "run"] } },
});
const clean = JSON.stringify({
  mcpServers: { fs: { command: "node", args: ["server.js", "./docs"] } },
});

describe("CLI entrypoint", () => {
  it("no arguments prints help to stderr and exits 2", async () => {
    const r = await runCli([]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("scan");
    expect(r.stderr).toContain("explain");
  });

  it("--help and --version exit 0", async () => {
    const help = await runCli(["--help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("scan");
    const version = await runCli(["--version"]);
    expect(version.code).toBe(0);
    expect(version.stdout).toContain("0.1.0");
    const scanHelp = await runCli(["scan", "--help"]);
    expect(scanHelp.code).toBe(0);
    expect(scanHelp.stdout).toContain("--format");
  });

  it("unknown options and commands exit 2", async () => {
    for (const args of [["--nope"], ["bogus-command"], ["explain"], ["scan", "--nope"]]) {
      const r = await runCli(args);
      expect(r.code, args.join(" ")).toBe(2);
    }
  });

  it("explain prints a rule (case-insensitive) and rejects unknown ids with exit 2", async () => {
    const ok = await runCli(["explain", "ag003"]);
    expect(ok.code).toBe(0);
    expect(ok.stdout).toContain("AG003");
    expect(ok.stdout).toContain("Remediation:");
    const bad = await runCli(["explain", "AG999"]);
    expect(bad.code).toBe(2);
    expect(bad.stderr).toContain("Unknown rule id");
  });

  it("scan of a clean project exits 0 in terminal format", async () => {
    const dir = await project({ ".mcp.json": clean });
    const r = await runCli(["scan", dir, "--no-secrets"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("No findings");
    expect(r.stdout).toContain("Analysis complete: yes");
  });

  it("scan of a risky project exits 1 and reports the finding", async () => {
    const dir = await project({ ".mcp.json": risky });
    const r = await runCli(["scan", dir, "--no-secrets"]);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("AG003");
    expect(r.stdout).toContain("High: 1");
  });

  it("scan --format json emits parseable JSON with completeness fields", async () => {
    const dir = await project({ ".mcp.json": risky });
    const r = await runCli(["scan", dir, "--format", "json", "--no-secrets"]);
    expect(r.code).toBe(1);
    const parsed = JSON.parse(r.stdout) as {
      tool: string;
      complete: boolean;
      skipped: unknown[];
      findings: { id: string }[];
    };
    expect(parsed.tool).toBe("permission-surface");
    expect(parsed.complete).toBe(true);
    expect(parsed.skipped).toEqual([]);
    expect(parsed.findings.map((f) => f.id)).toContain("AG003");
  });

  it("invalid --format and --severity exit 2 with a message", async () => {
    const dir = await project({ ".mcp.json": clean });
    const format = await runCli(["scan", dir, "--format", "yaml"]);
    expect(format.code).toBe(2);
    expect(format.stderr).toContain("Invalid --format");
    const severity = await runCli(["scan", dir, "--severity", "bogus"]);
    expect(severity.code).toBe(2);
    expect(severity.stderr).toContain("Invalid --severity");
  });

  it("--severity filters display but not the exit code", async () => {
    const dir = await project({ ".mcp.json": risky });
    const r = await runCli(["scan", dir, "--severity", "critical", "--no-secrets"]);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("High: 1");
    const high = await runCli(["scan", dir, "--severity", "high", "--no-secrets"]);
    expect(high.code).toBe(1);
    expect(high.stdout).toContain("AG003");
  });

  it("scan of a missing target exits 2", async () => {
    const r = await runCli(["scan", path.join(tmpdir(), "permission-surface-missing-xyz-123")]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Target not found");
  });

  it("scan defaults to the current directory", async () => {
    const dir = await project({ ".mcp.json": clean });
    const origCwd = process.cwd();
    process.chdir(dir);
    try {
      const r = await runCli(["scan", "--no-secrets"]);
      expect(r.code).toBe(0);
      expect(r.stdout).toContain("Configurations found: 1");
    } finally {
      process.chdir(origCwd);
    }
  });

  it("secret scan runs by default and --no-secrets skips it", async () => {
    const dir = await project({ "config.txt": `token = "npm_${"a".repeat(36)}"\n` });
    const withSecrets = await runCli(["scan", dir]);
    expect(withSecrets.code).toBe(1);
    expect(withSecrets.stdout).toContain("AG001");
    const without = await runCli(["scan", dir, "--no-secrets"]);
    expect(without.code).toBe(0);
    expect(without.stdout).not.toContain("AG001");
  });
});
