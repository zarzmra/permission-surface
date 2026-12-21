import { lstat, readFile, readdir, realpath, stat } from "node:fs/promises";
import path from "node:path";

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
      "A secret is written literally in configuration: a secret-named value, a URL with an embedded password, an environment reference with a literal fallback, a literal Authorization header, a private_key field, or a .env file present in the scanned tree. Clean ${VAR} / {env:VAR} references are not flagged.",
    remediation:
      "Replace literal values with ${VAR} / {env:VAR} references and keep .env files out of version control.",
    severity: "high",
  },
  AG003: {
    id: "AG003",
    title: "Dangerous command execution",
    description:
      "Configuration grants arbitrary shell or inline-code execution (shell interpreter with a -c style flag including combined flags such as -ec, interpreter inline code such as python3 -c, shell operators, or unrestricted Bash permission). A plain stdio server command is not flagged by itself, and entries in deny/ask lists are never reported as granted.",
    remediation:
      "Run the server binary directly with an argument array and scope shell permissions to specific commands.",
    severity: "high",
  },
  AG004: {
    id: "AG004",
    title: "Broad filesystem access",
    description:
      "A server or permission grants access to a root, home, or otherwise overly broad directory (for example Read(**) or Read(/)). A path scoped to a project directory such as Read(/home/user/project/**) is not broad.",
    remediation: "Scope filesystem access to the smallest project directory the server needs.",
    severity: "high",
  },
  AG005: {
    id: "AG005",
    title: "Destructive operation exposure",
    description:
      "Configuration explicitly allows delete/remove/drop-style tools or commands, or unrestricted write/edit permissions, without an approval control. Deny/ask list entries are not grants.",
    remediation: "Remove destructive tools from allowlists or require per-call approval for them.",
    severity: "medium",
  },
  AG006: {
    id: "AG006",
    title: "Remote server configuration",
    description:
      "An MCP server is reached over the network. Plain http is flagged higher than https. Only the origin is shown, with secret-shaped host labels redacted.",
    remediation: "Prefer https, verify the operator, and pin credentials to that origin only.",
    severity: "medium",
  },
  AG007: {
    id: "AG007",
    title: "Unrestricted network access",
    description:
      "Configuration explicitly grants network access to any host (wildcard domains such as * or **, or unrestricted fetch permission).",
    remediation: "Restrict network permissions to the specific domains the agent needs.",
    severity: "medium",
  },
  AG008: {
    id: "AG008",
    title: "Untrusted configuration source",
    description:
      "A symlink or referenced path escapes the scanned root, or configuration is loaded from an external location. Escaping symlinks are reported and never followed or read.",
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
      "A verifiable control is absent, for example a remote server with no auth headers/OAuth configured, or a configuration file that cannot be parsed (JSON and JSONC are both attempted) and therefore cannot be audited.",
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
/** Something that exists in scope but was not audited, with the reason. */
export interface SkippedEntry {
  file: string;
  reason: string;
}
export interface ScanResult {
  tool: string;
  version: string;
  target: string;
  filesInspected: number;
  configurationsFound: number;
  /** Counts of ALL findings, before the --severity display filter. */
  summary: Record<Severity, number>;
  /** Findings at or above the requested severity (all findings by default). */
  findings: Finding[];
  /** False when anything in scope could not be audited; see `skipped`. */
  complete: boolean;
  skipped: SkippedEntry[];
  severityFilter?: Severity;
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

/**
 * Heuristic: does this token look like a generic secret value rather than a
 * name? Used so secret-shaped values hiding in server names, tool names,
 * path segments, host labels, or file names are never printed literally.
 * Ordinary identifiers (lowercase words, hyphenated names, short ids) pass.
 */
function isSecretLikeToken(token: string): boolean {
  const core = token.replace(/[^A-Za-z0-9]/g, "");
  if (core.length < 12) return false;
  const hasLower = /[a-z]/.test(core);
  const hasUpper = /[A-Z]/.test(core);
  const hasDigit = /[0-9]/.test(core);
  if (/^[0-9a-fA-F]+$/.test(core) && core.length >= 24) return true; // long hex
  if (hasLower && hasUpper && hasDigit) return true; // mixed-case + digit, 12+
  if (hasDigit && (hasLower || hasUpper) && core.length >= 16) return true;
  if (/[+/=]/.test(token) && core.length >= 16 && hasDigit) return true; // base64-ish
  if (hasLower && hasUpper && core.length >= 28) return true;
  if (!hasUpper && !hasDigit && core.length >= 36) return true;
  return false;
}

export function redact(text: string): string {
  return text
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, "$1[REDACTED]@")
    .replace(
      /\$\{([A-Za-z_][A-Za-z0-9_]*)(:[-=+?]|[-=+?])[^}]+\}/g,
      (_m, name: string, op: string) => `\${${name}${op}[REDACTED]}`,
    )
    .replace(
      /((?:authorization|proxy-authorization)["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token)?\s*)[^\s"',}]+/gi,
      "$1[REDACTED]",
    )
    .replace(/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/-]+=*/gi, "$1 [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g, "[REDACTED]")
    .replace(
      /\b(?:sk|ghp|gho|ghu|ghs|ghr|github_pat|xox[baprs]|npm|glpat|AKIA)[-_][A-Za-z0-9_-]{8,}\b/g,
      "[REDACTED]",
    )
    .replace(
      /((?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|credential|private[_-]?key)["']?\s*[:=]\s*["']?)[^\s"',}]+/gi,
      "$1[REDACTED]",
    )
    .replace(/[A-Za-z0-9][A-Za-z0-9_~+=-]{11,}/g, (token) =>
      isSecretLikeToken(token) ? "[REDACTED]" : token,
    );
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
  ".claude.json",
  "opencode.json",
  "opencode.jsonc",
  "claude_desktop_config.json",
  "settings.json",
  "settings.local.json",
]);
const SENSITIVE_NAME =
  /(^|\/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|credentials(\.json)?)$/i;
const SENSITIVE_REF = /(\.env\b|\.ssh\b|id_rsa|id_ed25519|\.pem\b|\.aws\b|credentials)/i;
const ENV_REF_ONLY = /^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{env:[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)$/;
const PLACEHOLDER =
  /^(changeme|change-me|example|placeholder|your[-_].*|xxx+|\*+|<[^>]+>|todo|none|null|undefined|required|optional|redacted|\[redacted\])$/i;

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
    file: redact(file),
    evidence: redact(evidence),
    source,
    remediation: rule.remediation,
    ...(extra.line ? { line: extra.line } : {}),
    ...(extra.server ? { server: redact(extra.server) } : {}),
  };
}
function skippedEntry(file: string, reason: string): SkippedEntry {
  return { file: redact(file), reason };
}
function isConfigFile(rel: string): boolean {
  const base = path.posix.basename(rel);
  return (
    CONFIG_NAMES.has(base) ||
    rel.includes(".cursor/") ||
    rel.includes(".vscode/") ||
    /(^|\/)service-account[^/]*\.json$/i.test(rel)
  );
}
function isSensitiveFile(rel: string): boolean {
  return SENSITIVE_NAME.test(rel) && path.posix.basename(rel) !== ".env.example";
}

/** Parse JSON, falling back to JSONC (comments and trailing commas). */
export function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return JSON.parse(stripJsonc(text)) as unknown;
  }
}
function stripJsonc(text: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] as string;
    const next = text[i + 1] ?? "";
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      i--; // keep the newline
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i++; // land on the closing slash; loop increment moves past it
    } else {
      out += ch;
    }
  }
  // Remove trailing commas outside strings.
  let result = "";
  inString = false;
  escaped = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i] as string;
    if (inString) {
      result += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    if (ch === ",") {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j] as string)) j++;
      if (out[j] === "}" || out[j] === "]") continue;
    }
    result += ch;
  }
  return result;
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
async function walk(
  root: string,
  maxDepth: number,
  findings: Finding[],
  skipped: SkippedEntry[],
): Promise<WalkedFile[]> {
  const files: WalkedFile[] = [];
  let ignore: ((rel: string, isDir: boolean) => boolean)[] = [];
  try {
    ignore = parseGitignore(await readFile(path.join(root, ".gitignore"), "utf8"));
  } catch {
    // no .gitignore
  }
  const visit = async (dir: string, depth: number, relDir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      skipped.push(skippedEntry(relDir || ".", "directory could not be read; not audited"));
      return;
    }
    if (depth > maxDepth) {
      if (entries.length > 0) {
        skipped.push(
          skippedEntry(
            relDir || ".",
            `directory is deeper than the max depth of ${maxDepth}; contents not audited`,
          ),
        );
      }
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const rel = path.relative(root, abs).split(path.sep).join("/");
      if (entry.isSymbolicLink()) {
        let real: string;
        try {
          real = await realpath(abs);
        } catch {
          skipped.push(skippedEntry(rel, "broken symlink; target not audited"));
          continue;
        }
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
          skipped.push(
            skippedEntry(rel, "symlink resolves outside the scanned root; target not read"),
          );
        } else {
          skipped.push(
            skippedEntry(rel, "symlink is not followed; target not audited via this path"),
          );
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        if (ignore.some((m) => m(rel, true))) continue;
        await visit(abs, depth + 1, rel);
      } else if (entry.isFile()) {
        if (ignore.some((m) => m(rel, false))) {
          // Ordinary gitignored files are out of scope by design, but a
          // gitignored sensitive/config file must never be a silent clean:
          // the agent can still read it even though git cannot see it.
          if (isSensitiveFile(rel) || isConfigFile(rel)) {
            skipped.push(skippedEntry(rel, "gitignored sensitive/configuration file; not audited"));
          }
          continue;
        }
        files.push({ abs, rel });
      } else {
        skipped.push(skippedEntry(rel, "unsupported file type; not audited"));
      }
    }
  };
  await visit(root, 0, "");
  return files;
}

interface ServerEntry {
  name: string;
  raw: Record<string, unknown>;
}
function looksLikeServer(raw: Record<string, unknown>): boolean {
  return ["command", "url", "args", "env", "environment", "headers", "type"].some(
    (k) => raw[k] !== undefined,
  );
}
/**
 * Collect MCP server entries from every recognized shape, including nested
 * maps such as the per-project mcpServers inside .claude.json.
 */
export function extractServers(data: unknown): ServerEntry[] {
  const out: ServerEntry[] = [];
  const seenRaw = new Set<object>();
  const seenObjects = new Set<object>();
  const addMap = (map: Record<string, unknown>, requireServerShape: boolean): void => {
    for (const [name, raw] of Object.entries(map)) {
      if (!isRecord(raw) || seenRaw.has(raw)) continue;
      if (requireServerShape && !looksLikeServer(raw)) continue;
      seenRaw.add(raw);
      out.push({ name, raw });
    }
  };
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const v of value) visit(v);
      return;
    }
    if (!isRecord(value) || seenObjects.has(value)) return;
    seenObjects.add(value);
    for (const [key, v] of Object.entries(value)) {
      if (!isRecord(v)) continue;
      if (key === "mcpServers") addMap(v, false);
      else if (key === "servers") addMap(v, true);
      else if (key === "mcp") {
        if (isRecord(v["servers"])) addMap(v["servers"], true);
        else addMap(v, true);
      }
    }
    for (const v of Object.values(value)) visit(v);
  };
  visit(data);
  return out;
}

// --- Secret-value detection -------------------------------------------------

function keySegments(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}
function isSecretKey(key: string): boolean {
  const segments = keySegments(key);
  if (segments.length === 1 && (segments[0] === "key" || segments[0] === "auth")) return true;
  const joined = segments.join("_");
  if (joined === "private_key_id") return false;
  return (
    segments.some((s) =>
      ["token", "secret", "password", "passwd", "credential", "credentials"].includes(s),
    ) || /(^|_)(api_key|private_key|access_key|client_secret)($|_)/.test(joined)
  );
}
function isEnvRefOnly(value: string): boolean {
  return ENV_REF_ONLY.test(value.trim());
}
function isLiteralSecretValue(value: string): boolean {
  const v = value.trim();
  if (v.length < 8) return false;
  if (isEnvRefOnly(v) || v.startsWith("${") || v.startsWith("{env:")) return false;
  if (PLACEHOLDER.test(v)) return false;
  return true;
}
/** ${VAR:-literal} style fallback where the literal is a real embedded value. */
function hasLiteralFallback(value: string): boolean {
  const re = /\$\{([A-Za-z_][A-Za-z0-9_]*)\s*(?::[-=+?]|[-=+?])\s*([^}]+)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(value)) !== null) {
    const varName = m[1] as string;
    const literal = (m[2] as string).trim();
    if (!literal || literal.startsWith("$") || literal.startsWith("{")) continue;
    if (PLACEHOLDER.test(literal)) continue;
    if (isSecretKey(varName) || /authorization/i.test(varName)) return true;
    if (isSecretLikeToken(literal.replace(/[^A-Za-z0-9_~+=-]/g, ""))) return true;
  }
  return false;
}
function hasUrlUserinfo(value: string): boolean {
  const re = /[a-z][a-z0-9+.-]*:\/\/[^\s/@:]+:([^\s/@]+)@/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(value)) !== null) {
    const password = m[1] as string;
    if (!password.startsWith("$") && !password.startsWith("{")) return true;
  }
  return false;
}
function hasQuerySecret(value: string): boolean {
  const re = /[?&](?:password|passwd|token|api[_-]?key|secret|access[_-]?token)=([^&\s"'#]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(value)) !== null) {
    const v = m[1] as string;
    if (v.length >= 4 && !v.startsWith("$") && !v.startsWith("{") && !PLACEHOLDER.test(v)) {
      return true;
    }
  }
  return false;
}
/** Returns a short reason when a config string embeds a literal secret. */
function embeddedSecretReason(value: string): string | undefined {
  if (hasLiteralFallback(value)) return "an environment reference with a literal fallback value";
  if (hasUrlUserinfo(value)) return "a URL with an embedded password";
  if (hasQuerySecret(value)) return "a URL query parameter holding a literal secret";
  return undefined;
}
function isLiteralAuthorization(value: string): boolean {
  const v = value.trim();
  if (!v || isEnvRefOnly(v)) return false;
  const rest = v.replace(/^(Bearer|Basic|Token)\s+/i, "").trim();
  if (!rest || isEnvRefOnly(rest) || rest.startsWith("${") || rest.startsWith("{env:"))
    return false;
  if (PLACEHOLDER.test(rest)) return false;
  return rest.length >= 4;
}

// --- Permission-string analysis (grant context only) ------------------------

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
const INTERPRETERS = new Set(["python", "python3", "node", "deno", "bun", "perl", "ruby", "php"]);
const DESTRUCTIVE_CMD = /^(rm|rmdir|del|erase|drop|mkfs|dd|shred|truncate|format)$/i;

export function isBroadPath(value: string): boolean {
  const t = value.trim().replace(/\\/g, "/");
  if (["/", "~", "$HOME", "${HOME}", "..", "*", "**", "/home", "/Users", "/root"].includes(t)) {
    return true;
  }
  if (/^[A-Za-z]:\/?$/.test(t)) return true;
  const base = t.replace(/\/(\*\*|\*)$/, "").replace(/\/$/, "");
  if (["", "~", "$HOME", "${HOME}", "..", "/home", "/Users", "/root"].includes(base)) return true;
  if (/^\/(home|Users)\/[^/]+$/.test(base)) return true; // a home directory itself
  if (/^[A-Za-z]:\/Users\/[^/]+$/i.test(base)) return true;
  return false;
}
function isWildcardDomain(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const v = value.trim().toLowerCase();
  return ["*", "**", "*.*", "*.", "https://*", "http://*", "://*"].includes(v);
}

function analyzePermissionString(
  s: string,
  file: string,
  findings: Finding[],
  server?: string,
): void {
  const extra = server ? { server } : {};
  const trimmed = s.trim();
  if (trimmed === "*" || trimmed === "**") {
    findings.push(
      finding(
        "AG003",
        file,
        "unrestricted wildcard permission granted",
        "permission-surface",
        extra,
      ),
    );
    return;
  }
  const match = /^([A-Za-z][A-Za-z0-9_-]*)(?:\((.*)\))?$/s.exec(trimmed);
  if (!match) {
    if (/(delete|remove|drop|destroy|wipe)/i.test(trimmed) && !trimmed.includes(" ")) {
      findings.push(
        finding(
          "AG005",
          file,
          `destructive tool "${trimmed}" is pre-approved`,
          "permission-surface",
          extra,
        ),
      );
    }
    return;
  }
  const tool = match[1] as string;
  const arg = match[2]?.trim();
  const lower = tool.toLowerCase();
  if (lower === "bash" || lower === "shell") {
    if (arg === undefined || arg === "*" || arg === "**" || arg === "") {
      findings.push(
        finding("AG003", file, "unrestricted Bash permission granted", "permission-surface", extra),
      );
      return;
    }
    if (/[;&|`]|\$\(/.test(arg)) {
      findings.push(
        finding(
          "AG003",
          file,
          "Bash permission allows shell operators / command substitution",
          "permission-surface",
          extra,
        ),
      );
      return;
    }
    const words = arg.split(/\s+/);
    const cmd = (words[0] ?? "").toLowerCase();
    const hasWildcard = words.some((w) => w === "*" || w === "**");
    if (DESTRUCTIVE_CMD.test(cmd) && (hasWildcard || words.length > 1)) {
      findings.push(
        finding(
          "AG005",
          file,
          `destructive command permission "Bash(${cmd} ...)" granted`,
          "permission-surface",
          extra,
        ),
      );
    } else if (SHELLS.has(cmd) || INTERPRETERS.has(cmd)) {
      findings.push(
        finding(
          "AG003",
          file,
          `Bash permission grants shell/interpreter execution via "${cmd}"`,
          "permission-surface",
          extra,
        ),
      );
    } else if ((cmd === "curl" || cmd === "wget") && hasWildcard) {
      findings.push(
        finding(
          "AG007",
          file,
          `Bash permission grants unrestricted network download via "${cmd}"`,
          "permission-surface",
          extra,
        ),
      );
    } else if (cmd === "sudo") {
      findings.push(
        finding(
          "AG003",
          file,
          "Bash permission grants sudo execution",
          "permission-surface",
          extra,
        ),
      );
    }
    // Scoped commands such as Bash(git status) or Bash(npm test) are not flagged.
    return;
  }
  if (lower === "read" || lower === "edit" || lower === "write") {
    const label = tool;
    if (arg === undefined || arg === "") {
      findings.push(
        finding(
          lower === "read" ? "AG004" : "AG005",
          file,
          `unrestricted ${label} permission granted`,
          "permission-surface",
          extra,
        ),
      );
      return;
    }
    if (isBroadPath(arg)) {
      findings.push(
        finding(
          "AG004",
          file,
          `broad filesystem permission "${label}(${arg.slice(0, 40)})"`,
          "permission-surface",
          extra,
        ),
      );
      if (lower !== "read") {
        findings.push(
          finding(
            "AG005",
            file,
            `unrestricted ${label} permission granted`,
            "permission-surface",
            extra,
          ),
        );
      }
    }
    if (SENSITIVE_REF.test(arg)) {
      findings.push(
        finding(
          "AG009",
          file,
          `${label} permission references a sensitive file path`,
          "permission-surface",
          extra,
        ),
      );
    }
    return;
  }
  if (lower === "webfetch" || lower === "fetch" || lower === "websearch") {
    if (
      arg === undefined ||
      arg === "" ||
      arg === "*" ||
      arg === "**" ||
      /^domain:\*+$/.test(arg)
    ) {
      findings.push(
        finding(
          "AG007",
          file,
          `unrestricted ${tool} permission granted`,
          "permission-surface",
          extra,
        ),
      );
    }
    return;
  }
  if (/(delete|remove|drop|destroy|wipe)/i.test(tool)) {
    findings.push(
      finding(
        "AG005",
        file,
        `destructive tool "${tool}" is pre-approved`,
        "permission-surface",
        extra,
      ),
    );
  }
}

function sanitizeOrigin(url: string): { origin: string; insecure: boolean } {
  try {
    const parsed = new URL(url.replace(/\$\{[^}]+\}|\{env:[^}]+\}/g, "x"));
    const host = parsed.hostname
      .split(".")
      .map((label) => (isSecretLikeToken(label) ? "[REDACTED]" : label))
      .join(".");
    const port = parsed.port ? `:${parsed.port}` : "";
    return { origin: `${parsed.protocol}//${host}${port}`, insecure: parsed.protocol === "http:" };
  } catch {
    return { origin: "unparseable url", insecure: false };
  }
}

export function analyzeConfig(data: unknown, file: string): Finding[] {
  const findings: Finding[] = [];
  const servers = extractServers(data);
  const serverRaws = new Set<object>(servers.map((s) => s.raw));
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
    const headers = isRecord(raw["headers"]) ? raw["headers"] : {};
    const url = typeof raw["url"] === "string" ? raw["url"] : undefined;
    // AG003 dangerous shell / inline-code execution
    const firstWord = command ? (command.trim().split(/\s+/)[0] ?? "") : "";
    const base = path.posix.basename(firstWord.replace(/\\/g, "/")).toLowerCase();
    const shellInline =
      SHELLS.has(base) &&
      args.some(
        (a) => /^-[a-z]*c$/i.test(a) || ["/c", "-command", "--command"].includes(a.toLowerCase()),
      );
    const interpreterInline =
      INTERPRETERS.has(base) &&
      args.some((a) => ["-c", "-e", "--eval", "-r"].includes(a.toLowerCase()));
    if (shellInline || interpreterInline || (command && /[;&|`]|\$\(/.test(command))) {
      findings.push(
        finding(
          "AG003",
          file,
          interpreterInline
            ? `server "${name}" runs inline code through an interpreter`
            : `server "${name}" runs through a shell`,
          "permission-surface",
          { server: name },
        ),
      );
    }
    // AG002 literal secrets in env, headers, args, and the server URL.
    for (const [key, value] of Object.entries(env)) {
      if (typeof value !== "string") continue;
      const embedded = embeddedSecretReason(value);
      if (isSecretKey(key) && isLiteralSecretValue(value)) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" env[${key}] holds a literal value [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      } else if (embedded) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" env[${key}] contains ${embedded} [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      }
    }
    for (const [key, value] of Object.entries(headers)) {
      if (typeof value !== "string") continue;
      const embedded = embeddedSecretReason(value);
      if (/^authorization$/i.test(key) && isLiteralAuthorization(value)) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" has a literal Authorization header value [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      } else if (isSecretKey(key) && isLiteralSecretValue(value)) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" header[${key}] holds a literal value [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      } else if (embedded) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" header[${key}] contains ${embedded} [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      }
    }
    for (const value of args) {
      const embedded = embeddedSecretReason(value);
      if (embedded) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" argument contains ${embedded} [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      }
    }
    if (url && embeddedSecretReason(url)) {
      findings.push(
        finding(
          "AG002",
          file,
          `server "${name}" URL contains ${embeddedSecretReason(url)} [REDACTED]`,
          "permission-surface",
          { server: name },
        ),
      );
    }
    // AG004 broad filesystem / AG008 escape / AG009 sensitive refs in args+env values
    for (const value of [
      ...args,
      ...Object.values(env).filter((v): v is string => typeof v === "string"),
    ]) {
      if (isBroadPath(value)) {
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
      const { origin, insecure } = sanitizeOrigin(url);
      findings.push(
        finding("AG006", file, `server "${name}" is remote (${origin})`, "permission-surface", {
          server: name,
          severity: insecure ? "high" : "low",
        }),
      );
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
    // AG005/AG003/... pre-approved tools in grant lists only. Deny-style
    // lists (disallowedTools, deniedTools, ...) are never grants.
    for (const key of ["allowedTools", "autoApprove", "alwaysAllow", "tools"]) {
      const list = raw[key];
      if (Array.isArray(list)) {
        for (const tool of list) {
          if (typeof tool === "string") analyzePermissionString(tool, file, findings, name);
        }
      }
    }
    // AG007 unrestricted network, only when explicitly expressed as a grant
    const domains = raw["allowedDomains"] ?? raw["allowDomains"];
    if (
      raw["allowNetwork"] === true ||
      raw["network"] === "*" ||
      raw["network"] === "**" ||
      (Array.isArray(domains) && domains.some(isWildcardDomain))
    ) {
      findings.push(
        finding(
          "AG007",
          file,
          `server "${name}" has unrestricted network access`,
          "permission-surface",
          { server: name },
        ),
      );
    }
  }
  analyzeGeneric(data, file, findings, serverRaws);
  return findings;
}

type Context = "grant" | "deny" | "ask" | "neutral";
const GRANT_KEY =
  /^(allow|allowed|allowlist|allowedTools|alwaysAllow|autoApprove|approvedTools|grants?)$/i;
const DENY_KEY =
  /^(deny|denied|denylist|disallowedTools|deniedTools|blocked|blocklist|neverAllow|excludedTools)$/i;
const ASK_KEY = /^ask$/i;

/**
 * Context-aware walk of everything outside server entries: permission
 * strings only count as grants inside allow-style lists (never deny/ask),
 * while literal secrets count wherever they are written.
 */
function analyzeGeneric(
  data: unknown,
  file: string,
  findings: Finding[],
  serverRaws: Set<object>,
): void {
  const seen = new Set<object>();
  const checkStringSecret = (value: string, key?: string): void => {
    const embedded = embeddedSecretReason(value);
    if (embedded) {
      findings.push(
        finding(
          "AG002",
          file,
          key
            ? `configuration key "${key}" contains ${embedded} [REDACTED]`
            : `configuration value contains ${embedded} [REDACTED]`,
          "permission-surface",
        ),
      );
    }
  };
  const visit = (value: unknown, ctx: Context): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === "string") {
          checkStringSecret(item);
          if (ctx === "grant") analyzePermissionString(item, file, findings);
        } else {
          visit(item, ctx);
        }
      }
      return;
    }
    if (!isRecord(value) || seen.has(value) || serverRaws.has(value)) return;
    seen.add(value);
    for (const [key, v] of Object.entries(value)) {
      const childCtx: Context =
        ctx === "deny"
          ? "deny"
          : DENY_KEY.test(key)
            ? "deny"
            : ASK_KEY.test(key)
              ? "ask"
              : GRANT_KEY.test(key) || (key === "permissions" && Array.isArray(v))
                ? "grant"
                : ctx;
      if (
        /^(allowedDomains|allowDomains)$/i.test(key) &&
        childCtx !== "deny" &&
        Array.isArray(v) &&
        v.some(isWildcardDomain)
      ) {
        findings.push(
          finding(
            "AG007",
            file,
            "allowedDomains includes a wildcard domain (unrestricted network access)",
            "permission-surface",
          ),
        );
      }
      if (typeof v === "string") {
        if (/^authorization$/i.test(key) && isLiteralAuthorization(v)) {
          findings.push(
            finding(
              "AG002",
              file,
              "configuration has a literal Authorization value [REDACTED]",
              "permission-surface",
            ),
          );
        } else if (isSecretKey(key) && isLiteralSecretValue(v)) {
          findings.push(
            finding(
              "AG002",
              file,
              `configuration key "${key}" holds a literal secret value [REDACTED]`,
              "permission-surface",
            ),
          );
        } else {
          checkStringSecret(v, key);
        }
        if (childCtx === "grant") analyzePermissionString(v, file, findings);
      } else {
        visit(v, childCtx);
      }
    }
  };
  visit(data, "neutral");
}

export async function scanSecrets(content: string, file: string): Promise<Finding[]> {
  // Loaded lazily so --help/--version/usage errors stay fast.
  const { lintSource } = await import("@secretlint/core");
  const { presetRecommend } = await import("@secretlint/core/builtin");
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
  const skipped: SkippedEntry[] = [];
  const st = await lstat(root).catch(() => undefined);
  if (!st) throw new Error(`Target not found: ${target}`);
  let files: WalkedFile[];
  if (st.isSymbolicLink()) {
    const real = await realpath(root).catch(() => undefined);
    const realStat = real ? await stat(real).catch(() => undefined) : undefined;
    if (!real || !realStat) {
      throw new Error(`Target not found: ${target}`);
    }
    if (realStat.isDirectory()) {
      // An explicitly named directory symlink is resolved and audited.
      files = await walk(real, options.maxDepth ?? 12, findings, skipped);
    } else if (realStat.isFile()) {
      const parent = path.dirname(root);
      const relReal = path.relative(parent, real);
      if (relReal.startsWith("..") || path.isAbsolute(relReal)) {
        // Never read an external file through a symlink without AG008;
        // here it is reported and not read at all.
        findings.push(
          finding(
            "AG008",
            path.basename(root),
            "scan target is a symlink to a file outside its directory; external content not read",
            "permission-surface",
          ),
        );
        skipped.push(
          skippedEntry(
            path.basename(root),
            "symlink to an external file; content not read (AG008)",
          ),
        );
        files = [];
      } else {
        files = [{ abs: root, rel: path.basename(root) }];
      }
    } else {
      throw new Error(`Unsupported target type: ${target}`);
    }
  } else if (st.isDirectory()) {
    files = await walk(root, options.maxDepth ?? 12, findings, skipped);
  } else if (st.isFile()) {
    files = [{ abs: root, rel: path.basename(root) }];
  } else {
    throw new Error(`Unsupported target type: ${target}`);
  }
  let configurationsFound = 0;
  let filesInspected = 0;
  for (const file of files) {
    const fst = await lstat(file.abs).catch(() => undefined);
    if (!fst) {
      skipped.push(skippedEntry(file.rel, "file could not be stat'ed; not audited"));
      continue;
    }
    const base = path.posix.basename(file.rel);
    const isConfig = isConfigFile(file.rel);
    if (isSensitiveFile(file.rel)) {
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
      if (fst.size > maxFileBytes) {
        skipped.push(
          skippedEntry(
            file.rel,
            `sensitive file exceeds the ${maxFileBytes}-byte limit; contents not audited`,
          ),
        );
      }
      continue; // never read sensitive file contents
    }
    if (fst.size > maxFileBytes) {
      skipped.push(
        skippedEntry(file.rel, `file exceeds the ${maxFileBytes}-byte limit; not audited`),
      );
      continue;
    }
    let content: string;
    try {
      content = await readFile(file.abs, "utf8");
    } catch {
      skipped.push(skippedEntry(file.rel, "file could not be read; not audited"));
      continue;
    }
    if (content.includes("\0")) {
      if (isConfig) {
        configurationsFound++;
        findings.push(
          finding(
            "AG010",
            file.rel,
            "configuration file is binary and cannot be audited",
            "permission-surface",
          ),
        );
        skipped.push(skippedEntry(file.rel, "binary configuration file; not audited"));
      }
      continue; // generic binary files are out of scope
    }
    filesInspected++;
    if (isConfig) {
      configurationsFound++;
      try {
        const data: unknown = parseJsonc(content);
        findings.push(...analyzeConfig(data, file.rel));
      } catch {
        findings.push(
          finding(
            "AG010",
            file.rel,
            "configuration file could not be parsed as JSON/JSONC and cannot be audited",
            "permission-surface",
          ),
        );
        skipped.push(skippedEntry(file.rel, "configuration file could not be parsed; not audited"));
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
  const skippedSeen = new Set<string>();
  const dedupedSkipped = skipped.filter((s) => {
    const key = `${s.file}|${s.reason}`;
    if (skippedSeen.has(key)) return false;
    skippedSeen.add(key);
    return true;
  });
  // --severity filters what is DISPLAYED (>= the requested level). Summary
  // counts and the exit code always reflect every real finding, so asking
  // for critical can never turn existing high findings into a clean exit 0.
  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of deduped) summary[f.severity]++;
  const minRank = options.severity ? SEVERITY_RANK[options.severity] : 0;
  const filtered = deduped
    .filter((f) => SEVERITY_RANK[f.severity] >= minRank)
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file),
    );
  return {
    tool: TOOL_NAME,
    version: VERSION,
    target: redact(target),
    filesInspected,
    configurationsFound,
    summary,
    findings: filtered,
    complete: dedupedSkipped.length === 0,
    skipped: dedupedSkipped,
    ...(options.severity ? { severityFilter: options.severity } : {}),
  };
}

/**
 * Exit policy: 1 when any high/critical finding exists (before the display
 * filter) OR when the analysis was incomplete; 0 only for a complete scan
 * with no high/critical findings. Usage errors are 2 (handled by the CLI).
 */
export function exitCodeFor(result: ScanResult): number {
  const hasHigh =
    result.summary.high + result.summary.critical > 0 ||
    result.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK["high"]);
  return hasHigh || !result.complete ? 1 : 0;
}

export function formatTerminal(result: ScanResult, color = false): string {
  const paint = (code: string, s: string): string => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const lines: string[] = [
    paint("1", "permission-surface"),
    "Target",
    `  Path: ${redact(result.target)}`,
    `  Files inspected: ${result.filesInspected}`,
    `  Configurations found: ${result.configurationsFound}`,
    `  Analysis complete: ${result.complete ? "yes" : "NO — see Not audited below"}`,
    "Security findings",
  ];
  if (result.severityFilter) {
    lines.push(
      `  (showing findings at or above "${result.severityFilter}"; summary counts all findings)`,
    );
  }
  if (result.findings.length === 0) {
    const total =
      result.summary.critical + result.summary.high + result.summary.medium + result.summary.low;
    lines.push(
      !result.complete
        ? "  No findings shown, but the analysis is incomplete (see Not audited)."
        : total > 0
          ? "  No findings at or above the requested severity (see Summary)."
          : "  No findings.",
    );
  }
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
      `  File: ${redact(f.file)}${f.line ? `\n  Line: ${f.line}` : ""}${f.server ? `\n  Server: ${redact(f.server)}` : ""}`,
    );
    lines.push(`  Evidence: ${redact(f.evidence)}`);
    lines.push(`  Source: ${f.source}`);
  }
  if (result.skipped.length > 0) {
    lines.push("Not audited (analysis incomplete)");
    for (const s of result.skipped) {
      lines.push(`  ${redact(s.file)} — ${s.reason}`);
    }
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
