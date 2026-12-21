import { lstat, readFile, readdir, realpath } from "node:fs/promises";
import path from "node:path";
import { lintSource } from "@secretlint/core";
import { presetRecommend } from "@secretlint/core/builtin";

/** Product name approved by the owner on 2026-12-21. */
export const TOOL_NAME = "permission-surface";
export const VERSION = "0.1.0";

export type Severity = "critical" | "high" | "medium" | "low";
export const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
export interface RuleInfo {
  id: string;
  title: string;
  description: string;
  remediation: string;
  severity: Severity;
}
export const RULES: Record<string, RuleInfo> = {
  AG001: {
    id: "AG001",
    title: "Plaintext secret detected",
    description:
      "A credential-shaped value was found in a file by the Secretlint engine. The value is never printed.",
    remediation:
      "Remove the exposed credential, rotate it if it was real, and reference it through an environment variable instead.",
    severity: "high",
  },
  AG002: {
    id: "AG002",
    title: "Sensitive environment exposure",
    description:
      "A secret-named environment value is written literally in configuration, or a .env file with assignments is present in the scanned tree.",
    remediation:
      "Replace literal values with ${VAR} / {env:VAR} references and keep .env files out of version control.",
    severity: "high",
  },
  AG003: {
    id: "AG003",
    title: "Dangerous command execution",
    description:
      "Configuration grants arbitrary shell execution (shell interpreter with -c, shell operators, or unrestricted Bash permission). A plain stdio server command is not flagged by itself.",
    remediation:
      "Run the server binary directly with an argument array and scope shell permissions to specific commands.",
    severity: "high",
  },
  AG004: {
    id: "AG004",
    title: "Broad filesystem access",
    description:
      "A server or permission grants access to a root, home, or otherwise overly broad directory.",
    remediation: "Scope filesystem access to the smallest project directory the server needs.",
    severity: "high",
  },
  AG005: {
    id: "AG005",
    title: "Destructive operation exposure",
    description:
      "Configuration explicitly allows delete/remove/drop-style tools or unrestricted write/edit permissions without an approval control.",
    remediation: "Remove destructive tools from allowlists or require per-call approval for them.",
    severity: "medium",
  },
  AG006: {
    id: "AG006",
    title: "Remote server configuration",
    description:
      "An MCP server is reached over the network. Plain http is flagged higher than https. Only the origin is shown.",
    remediation: "Prefer https, verify the operator, and pin credentials to that origin only.",
    severity: "medium",
  },
  AG007: {
    id: "AG007",
    title: "Unrestricted network access",
    description:
      "Configuration explicitly grants network access to any host (wildcard domains or unrestricted fetch permission).",
    remediation: "Restrict network permissions to the specific domains the agent needs.",
    severity: "medium",
  },
  AG008: {
    id: "AG008",
    title: "Untrusted configuration source",
    description:
      "A symlink or referenced path escapes the scanned root, or configuration is loaded from an external location.",
    remediation:
      "Keep configuration inside the project and review anything loaded from outside it.",
    severity: "medium",
  },
  AG009: {
    id: "AG009",
    title: "Sensitive file access",
    description:
      "Configuration references sensitive files such as .env, private keys, or credential stores, or such a file exists in the tree. Contents are never read for this finding.",
    remediation:
      "Remove sensitive paths from agent/server access and rotate anything that may have been exposed.",
    severity: "high",
  },
  AG010: {
    id: "AG010",
    title: "Missing security controls",
    description:
      "A verifiable control is absent, for example a remote server with no auth headers/OAuth configured, or a configuration file that cannot be parsed and therefore cannot be audited.",
    remediation:
      "Configure authentication for remote servers and fix unparseable configuration so it can be audited.",
    severity: "low",
  },
};
export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  file: string;
  line?: number;
  server?: string;
  evidence: string;
  source: string;
  remediation: string;
}
export interface ScanResult {
  tool: string;
  version: string;
  target: string;
  filesInspected: number;
  configurationsFound: number;
  summary: Record<Severity, number>;
  findings: Finding[];
}
export interface ScanOptions {
  severity?: Severity;
  secrets?: boolean;
  maxFileBytes?: number;
  maxDepth?: number;
}

export function explain(id: string): RuleInfo | undefined {
  return RULES[id.toUpperCase()];
}
export function redact(text: string): string {
  return text
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, "$1[REDACTED]")
    .replace(/((?:api[_-]?key|token|secret|password)["'\s:=]+)[^\s"',}]+/gi, "$1[REDACTED]")
    .replace(/\b(?:sk|ghp|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{8,}\b/g, "[REDACTED]");
}

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
]);
const CONFIG_NAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "opencode.json",
  "opencode.jsonc",
  "claude_desktop_config.json",
  "settings.json",
  "settings.local.json",
]);
const SENSITIVE_NAME =
  /(^|\/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|credentials(\.json)?)$/i;
const SENSITIVE_REF = /(\.env\b|\.ssh\b|id_rsa|id_ed25519|\.pem\b|\.aws\b|credentials)/i;
const SECRET_KEY = /(api[_-]?key|token|secret|password|passwd|private[_-]?key)/i;
const ENV_REF_ONLY = /^(\$\{[^}]+\}|\{env:[^}]+\}|\$\{[A-Za-z_][A-Za-z0-9_]*\})$/;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function finding(
  id: string,
  file: string,
  evidence: string,
  source: string,
  extra: Partial<Finding> = {},
): Finding {
  const rule = RULES[id] as RuleInfo;
  return {
    id,
    severity: extra.severity ?? rule.severity,
    title: rule.title,
    file,
    evidence: redact(evidence),
    source,
    remediation: rule.remediation,
    ...(extra.line ? { line: extra.line } : {}),
    ...(extra.server ? { server: extra.server } : {}),
  };
}

/** Minimal .gitignore support: blank lines, comments, dir/ and * globs, root-relative names. */
export function parseGitignore(text: string): ((rel: string, isDir: boolean) => boolean)[] {
  const matchers: ((rel: string, isDir: boolean) => boolean)[] = [];
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("!")) continue;
    const dirOnly = line.endsWith("/");
    const pattern = line.replace(/^\//, "").replace(/\/$/, "");
    const regex = new RegExp(
      "^" +
        pattern
          .split("*")
          .map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
          .join("[^/]*") +
        "(/.*)?$",
    );
    matchers.push((rel, isDir) => {
      if (dirOnly && !isDir && !rel.includes("/")) return false;
      return regex.test(rel) || regex.test(path.posix.basename(rel));
    });
  }
  return matchers;
}

interface WalkedFile {
  abs: string;
  rel: string;
}
async function walk(root: string, maxDepth: number, findings: Finding[]): Promise<WalkedFile[]> {
  const files: WalkedFile[] = [];
  let ignore: ((rel: string, isDir: boolean) => boolean)[] = [];
  try {
    ignore = parseGitignore(await readFile(path.join(root, ".gitignore"), "utf8"));
  } catch {
    // no .gitignore
  }
  const visit = async (dir: string, depth: number): Promise<void> => {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const rel = path.relative(root, abs).split(path.sep).join("/");
      if (entry.isSymbolicLink()) {
        try {
          const real = await realpath(abs);
          const relReal = path.relative(root, real);
          if (relReal.startsWith("..") || path.isAbsolute(relReal)) {
            findings.push(
              finding(
                "AG008",
                rel,
                "symlink resolves outside the scanned root",
                "permission-surface",
              ),
            );
            continue;
          }
        } catch {
          continue;
        }
        const st = await lstat(abs).catch(() => undefined);
        if (st?.isFile()) files.push({ abs, rel });
        continue;
      }
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        if (ignore.some((m) => m(rel, true))) continue;
        await visit(abs, depth + 1);
      } else if (entry.isFile()) {
        if (ignore.some((m) => m(rel, false))) continue;
        files.push({ abs, rel });
      }
    }
  };
  await visit(root, 0);
  return files;
}

interface ServerEntry {
  name: string;
  raw: Record<string, unknown>;
}
export function extractServers(data: unknown): ServerEntry[] {
  if (!isRecord(data)) return [];
  let entries: Record<string, unknown> | undefined;
  if (isRecord(data["mcpServers"])) entries = data["mcpServers"];
  else if (isRecord(data["servers"])) entries = data["servers"];
  else if (isRecord(data["mcp"])) {
    const mcp = data["mcp"];
    entries = isRecord(mcp["servers"]) ? (mcp["servers"] as Record<string, unknown>) : mcp;
  }
  if (!entries) return [];
  return Object.entries(entries)
    .filter(([, v]) => isRecord(v))
    .map(([name, raw]) => ({ name, raw: raw as Record<string, unknown> }));
}

function stringsOf(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) stringsOf(v, out);
  else if (isRecord(value)) for (const v of Object.values(value)) stringsOf(v, out);
  return out;
}

const SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
]);
const BROAD_PATHS = new Set([
  "/",
  "~",
  "$HOME",
  "${HOME}",
  "C:\\",
  "C:/",
  "/Users",
  "/home",
  "/root",
  "..",
  "../",
]);

export function analyzeConfig(data: unknown, file: string): Finding[] {
  const findings: Finding[] = [];
  const servers = extractServers(data);
  for (const { name, raw } of servers) {
    const commandRaw = raw["command"];
    const command =
      typeof commandRaw === "string"
        ? commandRaw
        : Array.isArray(commandRaw) && typeof commandRaw[0] === "string"
          ? commandRaw[0]
          : undefined;
    const args: string[] = [
      ...(Array.isArray(raw["args"])
        ? (raw["args"] as unknown[]).filter((a): a is string => typeof a === "string")
        : []),
      ...(Array.isArray(commandRaw)
        ? (commandRaw as unknown[]).slice(1).filter((a): a is string => typeof a === "string")
        : []),
    ];
    const env = isRecord(raw["env"])
      ? raw["env"]
      : isRecord(raw["environment"])
        ? raw["environment"]
        : {};
    const url = typeof raw["url"] === "string" ? raw["url"] : undefined;
    // AG003 dangerous shell execution
    const base = command ? path.posix.basename(command.replace(/\\/g, "/")).toLowerCase() : "";
    if (
      (SHELLS.has(base) && args.some((a) => ["-c", "/c", "-command"].includes(a.toLowerCase()))) ||
      (command && /[;&|`]|\$\(/.test(command))
    ) {
      findings.push(
        finding("AG003", file, `server "${name}" runs through a shell`, "permission-surface", {
          server: name,
        }),
      );
    }
    // AG002 literal secret env values
    for (const [key, value] of Object.entries(env)) {
      if (
        typeof value === "string" &&
        SECRET_KEY.test(key) &&
        value.length >= 8 &&
        !ENV_REF_ONLY.test(value.trim())
      ) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" env[${key}] holds a literal value [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      }
    }
    // AG004 broad filesystem / AG008 escape / AG009 sensitive refs in args+env values
    for (const value of [
      ...args,
      ...Object.values(env).filter((v): v is string => typeof v === "string"),
    ]) {
      if (BROAD_PATHS.has(value.trim())) {
        findings.push(
          finding(
            "AG004",
            file,
            `server "${name}" is granted broad path "${value.trim()}"`,
            "permission-surface",
            { server: name },
          ),
        );
      } else if (
        value.startsWith("../") &&
        value.split("/").filter((s) => s === "..").length >= 2
      ) {
        findings.push(
          finding(
            "AG008",
            file,
            `server "${name}" references a path escaping the project`,
            "permission-surface",
            { server: name },
          ),
        );
      }
      if (SENSITIVE_REF.test(value)) {
        findings.push(
          finding(
            "AG009",
            file,
            `server "${name}" references a sensitive file path`,
            "permission-surface",
            { server: name },
          ),
        );
      }
    }
    // AG006 remote + AG010 missing auth
    if (url) {
      let origin = "unparseable url";
      let insecure = false;
      try {
        const parsed = new URL(url.replace(/\$\{[^}]+\}|\{env:[^}]+\}/g, "x"));
        origin = parsed.origin;
        insecure = parsed.protocol === "http:";
      } catch {
        // keep generic origin
      }
      findings.push(
        finding("AG006", file, `server "${name}" is remote (${origin})`, "permission-surface", {
          server: name,
          severity: insecure ? "high" : "low",
        }),
      );
      const headers = isRecord(raw["headers"]) ? raw["headers"] : {};
      if (Object.keys(headers).length === 0 && raw["oauth"] === undefined) {
        findings.push(
          finding(
            "AG010",
            file,
            `remote server "${name}" has no auth headers or OAuth configured`,
            "permission-surface",
            { server: name },
          ),
        );
      }
    }
    // AG005 destructive tools explicitly allowed
    for (const key of ["allowedTools", "autoApprove", "alwaysAllow", "tools"]) {
      const list = raw[key];
      if (Array.isArray(list)) {
        for (const tool of list) {
          if (typeof tool === "string" && /(delete|remove|drop|destroy|wipe)/i.test(tool)) {
            findings.push(
              finding(
                "AG005",
                file,
                `server "${name}" pre-approves destructive tool "${tool}"`,
                "permission-surface",
                { server: name },
              ),
            );
          }
        }
      }
    }
    // AG007 unrestricted network, only when explicitly expressed
    const domains = raw["allowedDomains"] ?? raw["allowDomains"];
    if (
      raw["allowNetwork"] === true ||
      raw["network"] === "*" ||
      (Array.isArray(domains) && domains.includes("*"))
    ) {
      findings.push(
        finding(
          "AG007",
          file,
          `server "${name}" has unrestricted network access`,
          "permission-surface",
          {
            server: name,
          },
        ),
      );
    }
  }
  // Agent permission blocks (Claude Code style settings and similar).
  const allStrings = stringsOf(data);
  for (const s of allStrings) {
    if (/^Bash\(\*\)$/.test(s) || s === "Bash") {
      findings.push(
        finding("AG003", file, "unrestricted Bash permission granted", "permission-surface"),
      );
    }
    if (/^(Edit|Write)\(\*\)$/.test(s)) {
      findings.push(
        finding("AG005", file, `unrestricted ${s} permission granted`, "permission-surface"),
      );
    }
    if (/^WebFetch\(\*\)$/.test(s) || s === "WebFetch") {
      findings.push(
        finding("AG007", file, "unrestricted WebFetch permission granted", "permission-surface"),
      );
    }
    if (/^(Read|Edit|Write)\((\/|~|\$HOME)/.test(s)) {
      findings.push(
        finding(
          "AG004",
          file,
          `broad filesystem permission "${s.slice(0, 40)}"`,
          "permission-surface",
        ),
      );
    }
  }
  return findings;
}

export async function scanSecrets(content: string, file: string): Promise<Finding[]> {
  const result = await lintSource({
    source: { filePath: file, content, contentType: "text" },
    options: {
      maskSecrets: true,
      config: {
        rules: [{ id: "@secretlint/secretlint-rule-preset-recommend", rule: presetRecommend }],
      },
    },
  });
  return result.messages.map((m) =>
    finding("AG001", file, `[REDACTED] (${m.ruleId})`, "secretlint", { line: m.loc.start.line }),
  );
}

export async function scan(target: string, options: ScanOptions = {}): Promise<ScanResult> {
  const root = path.resolve(target);
  const maxFileBytes = options.maxFileBytes ?? 1024 * 1024;
  const findings: Finding[] = [];
  const st = await lstat(root).catch(() => undefined);
  if (!st) throw new Error(`Target not found: ${target}`);
  const files = st.isDirectory()
    ? await walk(root, options.maxDepth ?? 12, findings)
    : [{ abs: root, rel: path.basename(root) }];
  let configurationsFound = 0;
  let filesInspected = 0;
  for (const file of files) {
    const fst = await lstat(file.abs).catch(() => undefined);
    if (!fst || fst.size > maxFileBytes) continue;
    const base = path.posix.basename(file.rel);
    const isConfig =
      CONFIG_NAMES.has(base) || file.rel.includes(".cursor/") || file.rel.includes(".vscode/");
    if (SENSITIVE_NAME.test(file.rel) && base !== ".env.example") {
      findings.push(
        finding(
          "AG009",
          file.rel,
          "sensitive file present in scanned tree (contents not read)",
          "permission-surface",
        ),
      );
      if (base.startsWith(".env")) {
        findings.push(
          finding(
            "AG002",
            file.rel,
            ".env file present; keep it out of version control and agent access",
            "permission-surface",
            { severity: "medium" },
          ),
        );
      }
      continue; // never read sensitive file contents
    }
    let content: string;
    try {
      content = await readFile(file.abs, "utf8");
    } catch {
      continue;
    }
    if (content.includes("\0")) continue; // binary
    filesInspected++;
    if (isConfig) {
      configurationsFound++;
      try {
        const data: unknown = JSON.parse(content);
        findings.push(...analyzeConfig(data, file.rel));
      } catch {
        findings.push(
          finding(
            "AG010",
            file.rel,
            "configuration file could not be parsed as JSON and cannot be audited",
            "permission-surface",
          ),
        );
      }
    }
    if (options.secrets !== false) {
      findings.push(...(await scanSecrets(content, file.rel)));
    }
  }
  // Dedupe identical findings (same rule/file/line/server/evidence).
  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    const key = [f.id, f.file, f.line ?? "", f.server ?? "", f.evidence].join("|");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const minRank = options.severity ? SEVERITY_RANK[options.severity] : 0;
  const filtered = deduped
    .filter((f) => SEVERITY_RANK[f.severity] >= minRank)
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file),
    );
  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of filtered) summary[f.severity]++;
  return {
    tool: TOOL_NAME,
    version: VERSION,
    target,
    filesInspected,
    configurationsFound,
    summary,
    findings: filtered,
  };
}

export function exitCodeFor(result: ScanResult): number {
  return result.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK["high"]) ? 1 : 0;
}

export function formatTerminal(result: ScanResult, color = false): string {
  const paint = (code: string, s: string): string => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const lines: string[] = [
    paint("1", "permission-surface"),
    "Target",
    `  Path: ${result.target}`,
    `  Files inspected: ${result.filesInspected}`,
    `  Configurations found: ${result.configurationsFound}`,
    "Security findings",
  ];
  if (result.findings.length === 0) lines.push("  No findings.");
  for (const f of result.findings) {
    const sev = f.severity.toUpperCase();
    const painted =
      f.severity === "high" || f.severity === "critical"
        ? paint("31", sev)
        : f.severity === "medium"
          ? paint("33", sev)
          : sev;
    lines.push(`${painted}  ${f.id}  ${f.title}`);
    lines.push(
      `  File: ${f.file}${f.line ? `\n  Line: ${f.line}` : ""}${f.server ? `\n  Server: ${f.server}` : ""}`,
    );
    lines.push(`  Evidence: ${f.evidence}`);
    lines.push(`  Source: ${f.source}`);
  }
  lines.push(
    "Summary",
    `  Critical: ${result.summary.critical}`,
    `  High: ${result.summary.high}`,
    `  Medium: ${result.summary.medium}`,
    `  Low: ${result.summary.low}`,
  );
  return lines.join("\n");
}
