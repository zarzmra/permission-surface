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
      "A credential-shaped value was found in a file by the Secretlint engine, or by one of the supplemental rules for modern key formats (OpenAI sk-proj-/sk-svcacct-/sk-admin-, GitHub ghp_/gho_/ghu_/ghs_/ghr_ and github_pat_). The value is never printed.",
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
  /**
   * Agent configuration files found in a format or location whose
   * permission semantics this tool does not interpret (Codex TOML, Windsurf,
   * Continue YAML, ...). Each one is also listed in `skipped` and makes the
   * analysis incomplete.
   */
  unsupportedConfigurations: number;
  /** False when the secret scan was disabled (--no-secrets). */
  secretScan: boolean;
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

/**
 * Names and paths come from the scanned repository. Control characters (ANSI
 * escapes, newlines, C1 controls) and bidirectional overrides in them could
 * clear the terminal or forge report lines, so each one becomes U+FFFD.
 */
function singleLine(text: string): string {
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  return text.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, "\uFFFD");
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
    file: redact(singleLine(file)),
    evidence: redact(singleLine(evidence)),
    source,
    remediation: rule.remediation,
    ...(extra.line ? { line: extra.line } : {}),
    ...(extra.server ? { server: redact(singleLine(extra.server)) } : {}),
  };
}
function skippedEntry(file: string, reason: string): SkippedEntry {
  return { file: redact(singleLine(file)), reason };
}
function isConfigFile(rel: string): boolean {
  const base = path.posix.basename(rel);
  return (
    CONFIG_NAMES.has(base) ||
    // Only JSON files there: .cursor/rules/*.mdc and similar are plain text.
    /(^|\/)\.(cursor|vscode)\/.*\.jsonc?$/i.test(rel) ||
    /(^|\/)hooks\/hooks\.json$/.test(rel) || // Claude Code plugin hooks
    /(^|\/)service-account[^/]*\.json$/i.test(rel)
  );
}
/**
 * Agent/MCP configuration locations that are recognized but NOT interpreted.
 * Finding one must never yield a clean, complete audit: it is listed under
 * `skipped` as an unsupported format. Returns a short format label, or
 * undefined for anything else.
 */
export function unsupportedConfigKind(rel: string): string | undefined {
  const lower = rel.toLowerCase();
  const base = path.posix.basename(lower);
  const ext = path.posix.extname(base);
  if (isConfigFile(rel)) return undefined; // interpreted
  const structured = [".json", ".jsonc", ".toml", ".yaml", ".yml"].includes(ext);
  if (!structured) return undefined;
  if (/(^|\/)\.codex\//.test(lower)) return "Codex (TOML)";
  if (/(^|\/)\.windsurf\//.test(lower) || /(^|\/)\.codeium\//.test(lower)) return "Windsurf";
  if (/(^|\/)\.continue\//.test(lower)) return "Continue";
  if (/(^|\/)\.gemini\//.test(lower)) return "Gemini CLI";
  if (/(^|\/)\.(aider\.conf\.ya?ml)$/.test(lower)) return "Aider";
  // Any other structured file whose name says it configures MCP servers
  // (mcp_config.json, cline_mcp_settings.json, mcp.yaml, mcp-servers.toml).
  if (/(^|[^a-z])mcp([^a-z]|$)/.test(base)) {
    if (ext === ".toml") return "MCP (TOML)";
    if (ext === ".yaml" || ext === ".yml") return "MCP (YAML)";
    return "MCP (unrecognized JSON layout or file name)";
  }
  return undefined;
}
function isAgentConfigPath(rel: string): boolean {
  return isConfigFile(rel) || unsupportedConfigKind(rel) !== undefined;
}
function isSensitiveFile(rel: string): boolean {
  return SENSITIVE_NAME.test(rel) && path.posix.basename(rel) !== ".env.example";
}

/** Parse JSON, falling back to JSONC (comments and trailing commas). */
export function parseJsonc(source: string): unknown {
  const text = source.replace(/^\uFEFF/, "");
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return JSON.parse(stripJsonc(text)) as unknown;
  }
}
/** Decode UTF-8, or UTF-16 when a byte order mark says so. */
function decodeText(bytes: Buffer): string {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes);
  return bytes.toString("utf8");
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

/**
 * .gitignore support with faithful Git semantics (gitignore(5)) for the
 * working-tree `.gitignore` files in the scanned root and its subdirectories:
 *
 * - Blank lines match nothing; a line starting with `#` is a comment
 *   (`\#` is a literal `#`). Trailing spaces are stripped unless escaped
 *   with a backslash; leading spaces are literal. CRLF line endings are
 *   accepted.
 * - A leading `!` negates the pattern (`\!` is a literal `!`); the last
 *   matching pattern decides.
 * - A trailing `/` matches directories only (and therefore everything under
 *   a matched directory).
 * - A pattern with no slash (other than the trailing directory slash)
 *   matches the basename at any level below the `.gitignore` directory.
 * - A pattern with a slash at the beginning or in the middle is relative to
 *   the directory containing the `.gitignore` file.
 * - `*` matches anything except `/`, `?` matches one character except `/`,
 *   and `[...]` is a character class (ranges, `[!...]`/`[^...]` negation,
 *   and POSIX classes such as `[[:alpha:]]`) that never matches `/`.
 * - A double-star as a whole path segment crosses directories: leading,
 *   it matches in all directories; trailing, it matches everything inside
 *   the preceding directory (but not that directory itself); in the
 *   middle, it matches zero or more directories. Consecutive asterisks
 *   inside a segment are ordinary single-star wildcards, as in Git.
 * - A backslash escapes the next character literally.
 * - Git's re-inclusion rule: it is not possible to re-include a file if a
 *   parent directory of that file is excluded. Negations can re-include a
 *   file only when no ancestor directory is itself excluded (for example
 *   'config/*' plus '!config/keep.json' works, while 'config/' plus
 *   '!config/keep.json' does not).
 * - Patterns in a subdirectory `.gitignore` apply relative to that
 *   subdirectory and override patterns from shallower files. The global
 *   gitignore and `.git/info/exclude` are not read (not applying them only
 *   ever audits more, never less).
 *
 * A rule that cannot be interpreted reliably (unterminated or invalid
 * character class, unknown POSIX class, trailing backslash, escaped slash,
 * empty pattern or negation, empty/`.`/`..` path segment, NUL byte) is NOT
 * applied and is reported in `unsupported`; the walker turns that into an
 * explicit incomplete-analysis entry instead of a silent clean.
 */
export interface GitignoreUnsupportedRule {
  /** 1-based line number in the .gitignore file. */
  line: number;
  /** Why the rule could not be interpreted (never contains the raw rule). */
  reason: string;
}
export interface CompiledGitignore {
  /**
   * True when `rel` (POSIX path relative to the .gitignore directory) is
   * ignored, including Git's parent-directory exclusion rule.
   */
  isIgnored: (rel: string, isDir: boolean) => boolean;
  /**
   * Last-matching-pattern decision for exactly this path (no ancestor
   * logic): true = ignored, false = re-included by a negation, undefined =
   * no pattern matches.
   */
  decision: (rel: string, isDir: boolean) => boolean | undefined;
  unsupported: GitignoreUnsupportedRule[];
}

interface GitignoreRule {
  negated: boolean;
  dirOnly: boolean;
  anchored: boolean;
  regex: RegExp;
}

const POSIX_CLASSES: Record<string, string> = {
  alnum: "A-Za-z0-9",
  alpha: "A-Za-z",
  blank: " \\t",
  cntrl: "\\x00-\\x1f\\x7f",
  digit: "0-9",
  graph: "!-~",
  lower: "a-z",
  print: " -~",
  punct: "!-/:-@\\[-`{-~",
  space: "\\s",
  upper: "A-Z",
  xdigit: "A-Fa-f0-9",
};

function escapeRegexChar(ch: string): string {
  return /[.+^${}()|[\]\\]/.test(ch) ? `\\${ch}` : ch;
}

/** Compile one `[...]` class starting at `start`; returns regex + next index. */
function compileClass(segment: string, start: number): { regex: string; next: number } {
  let i = start + 1;
  let negated = false;
  if (segment[i] === "!" || segment[i] === "^") {
    negated = true;
    i++;
  }
  let content = "";
  if (segment[i] === "]") {
    content += "\\]";
    i++;
  }
  let closed = false;
  while (i < segment.length) {
    const ch = segment[i] as string;
    if (ch === "]") {
      closed = true;
      i++;
      break;
    }
    if (ch === "/") throw new Error("slash inside character class");
    if (ch === "[" && segment[i + 1] === ":") {
      const end = segment.indexOf(":]", i + 2);
      if (end === -1) throw new Error("unterminated POSIX character class");
      const name = segment.slice(i + 2, end);
      if (name.startsWith("^")) throw new Error("negated POSIX character class");
      const ranges = POSIX_CLASSES[name];
      if (ranges === undefined) throw new Error("unknown POSIX character class");
      content += ranges;
      i = end + 2;
      continue;
    }
    if (ch === "\\") {
      const next = segment[i + 1];
      if (next === undefined) throw new Error("trailing backslash");
      content += next === "-" ? "\\-" : escapeRegexChar(next).replace(/^\^/, "\\^");
      i += 2;
      continue;
    }
    content += ch === "^" ? "\\^" : ch;
    i++;
  }
  if (!closed) throw new Error("unterminated character class");
  if (content === "") throw new Error("empty character class");
  const regex = `(?![/])[${negated ? "^" : ""}${content}]`;
  try {
    new RegExp(regex);
  } catch {
    throw new Error("invalid character class or range");
  }
  return { regex, next: i };
}

/**
 * Compile one path segment (no `/`) to a regex fragment.
 *
 * `*a*a*a*b` written as `[^/]*a[^/]*a...` backtracks for a time that grows
 * with the length of the name to the power of the number of stars, so a
 * hostile .gitignore could hang the scan. For a glob, the earliest match of
 * the text after a star is always good enough, so every star except the last
 * takes its shortest match inside a lookahead and never gives it back.
 */
let starGroups = 0;
function compileSegment(segment: string): string {
  const chunks: string[] = [""];
  let i = 0;
  while (i < segment.length) {
    const ch = segment[i] as string;
    let piece: string;
    if (ch === "*") {
      while (segment[i] === "*") i++;
      chunks.push("");
      continue;
    } else if (ch === "?") {
      piece = "[^/]";
      i++;
    } else if (ch === "[") {
      const compiled = compileClass(segment, i);
      piece = compiled.regex;
      i = compiled.next;
    } else if (ch === "\\") {
      const next = segment[i + 1];
      if (next === undefined) throw new Error("trailing backslash");
      piece = escapeRegexChar(next);
      i += 2;
    } else {
      piece = escapeRegexChar(ch);
      i++;
    }
    chunks[chunks.length - 1] += piece;
  }
  let out = chunks[0] as string;
  for (let n = 1; n < chunks.length; n++) {
    if (n === chunks.length - 1) out += `[^/]*${chunks[n]}`;
    else {
      const group = `star${starGroups++}`;
      out += `(?=(?<${group}>[^/]*?${chunks[n]}))\\k<${group}>`;
    }
  }
  return out;
}

/** Compile an anchored pattern (segments joined by `/`) to a full regex. */
function compileAnchored(pattern: string): RegExp {
  const segments = pattern.split("/");
  for (const segment of segments) {
    if (segment === "") throw new Error("empty path segment");
    if (segment === "." || segment === "..") throw new Error("dot path segment");
  }
  let out = "^";
  let needSlash = false;
  let i = 0;
  while (i < segments.length) {
    const segment = segments[i] as string;
    if (segment === "**") {
      // Consume a run of consecutive ** segments as one.
      let j = i;
      while (j < segments.length && segments[j] === "**") j++;
      if (j === segments.length) {
        // Trailing /** : everything inside, but not the directory itself.
        // A lone ** (i === 0) matches everything.
        out += i === 0 ? ".*" : "/.+";
      } else if (i === 0) {
        out += "(?:[^/]+/)*"; // leading **/ : zero or more directories
      } else {
        out += "/(?:[^/]+/)*"; // /**/ : zero or more directories
      }
      needSlash = false;
      i = j;
      continue;
    }
    if (needSlash) out += "/";
    out += compileSegment(segment);
    needSlash = true;
    i++;
  }
  return new RegExp(`${out}$`);
}

function compileRule(rawPattern: string): GitignoreRule {
  if (rawPattern.includes("\0")) throw new Error("NUL byte in pattern");
  if (rawPattern.includes("\\/")) throw new Error("escaped slash in pattern");
  let negated = false;
  let pattern = rawPattern;
  if (pattern.startsWith("!")) {
    negated = true;
    pattern = pattern.slice(1);
    if (pattern === "") throw new Error("negation without a pattern");
  }
  let dirOnly = false;
  if (pattern.endsWith("/")) {
    dirOnly = true;
    pattern = pattern.slice(0, -1);
    if (pattern === "") throw new Error("empty pattern");
  }
  const anchored = pattern.includes("/");
  if (pattern.startsWith("/")) pattern = pattern.slice(1);
  if (pattern === "") throw new Error("empty pattern");
  const regex = anchored ? compileAnchored(pattern) : new RegExp(`^${compileSegment(pattern)}$`);
  return { negated, dirOnly, anchored, regex };
}

/** Strip trailing spaces that are not backslash-escaped (Git rule). */
function stripTrailingSpaces(line: string): string {
  let end = line.length;
  while (end > 0 && line[end - 1] === " ") {
    let backslashes = 0;
    let k = end - 2;
    while (k >= 0 && line[k] === "\\") {
      backslashes++;
      k--;
    }
    if (backslashes % 2 === 1) break; // escaped space: literal, keep it
    end--;
  }
  return line.slice(0, end);
}

export function compileGitignore(text: string): CompiledGitignore {
  const rules: GitignoreRule[] = [];
  const unsupported: GitignoreUnsupportedRule[] = [];
  const lines = text.split("\n");
  for (let index = 0; index < lines.length; index++) {
    let line = lines[index] as string;
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (line.startsWith("#")) continue;
    line = stripTrailingSpaces(line);
    if (line === "") continue;
    try {
      rules.push(compileRule(line));
    } catch (err) {
      unsupported.push({
        line: index + 1,
        reason: err instanceof Error ? err.message : "unparseable rule",
      });
    }
  }
  const decision = (rel: string, isDir: boolean): boolean | undefined => {
    const clean = rel.replace(/^\.\//, "").replace(/\/$/, "");
    if (clean === "") return undefined;
    let result: boolean | undefined;
    for (const rule of rules) {
      if (rule.dirOnly && !isDir) continue;
      const target = rule.anchored ? clean : path.posix.basename(clean);
      if (rule.regex.test(target)) result = !rule.negated;
    }
    return result;
  };
  const isIgnored = (rel: string, isDir: boolean): boolean => {
    const clean = rel.replace(/^\.\//, "").replace(/\/$/, "");
    if (clean === "") return false;
    const parts = clean.split("/");
    // Git: a file cannot be re-included if a parent directory is excluded.
    for (let i = 1; i < parts.length; i++) {
      if (decision(parts.slice(0, i).join("/"), true) === true) return true;
    }
    return decision(clean, isDir) === true;
  };
  return { isIgnored, decision, unsupported };
}

/**
 * Compatibility wrapper: returns a single combined matcher (negation order
 * and the parent-directory rule included). Use `compileGitignore` when the
 * list of unsupported rules matters — the scanner does, so an uninterpretable
 * rule becomes explicit incomplete analysis rather than a silent clean.
 */
export function parseGitignore(text: string): ((rel: string, isDir: boolean) => boolean)[] {
  return [compileGitignore(text).isIgnored];
}

interface WalkedFile {
  abs: string;
  rel: string;
}

interface IgnoreSet {
  /** POSIX directory (relative to the scanned root) holding the .gitignore. */
  base: string;
  compiled: CompiledGitignore;
}

/**
 * Load one directory's .gitignore. Unsupported rules and unreadable files
 * become explicit not-audited entries: a rule we cannot interpret must
 * never turn into a silent clean. A symlinked .gitignore is not read here;
 * the symlink entry itself is reported by the walker.
 */
async function loadGitignore(
  dirAbs: string,
  relDir: string,
  skipped: SkippedEntry[],
): Promise<IgnoreSet | undefined> {
  const abs = path.join(dirAbs, ".gitignore");
  const rel = relDir ? `${relDir}/.gitignore` : ".gitignore";
  let st;
  try {
    st = await lstat(abs);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    skipped.push(skippedEntry(rel, ".gitignore could not be stat'ed; its rules were not applied"));
    return undefined;
  }
  if (st.isSymbolicLink()) return undefined;
  if (!st.isFile()) {
    skipped.push(skippedEntry(rel, ".gitignore is not a regular file; its rules were not applied"));
    return undefined;
  }
  let text: string;
  try {
    text = await readFile(abs, "utf8");
  } catch {
    skipped.push(skippedEntry(rel, ".gitignore could not be read; its rules were not applied"));
    return undefined;
  }
  const compiled = compileGitignore(text);
  for (const rule of compiled.unsupported) {
    skipped.push(
      skippedEntry(
        rel,
        `unsupported .gitignore rule at line ${rule.line} (${rule.reason}); rule not applied, analysis incomplete`,
      ),
    );
  }
  return { base: relDir, compiled };
}

/** Last-matching-pattern decision across ignore files, shallow to deep. */
function decisionWithSets(sets: IgnoreSet[], rel: string, isDir: boolean): boolean | undefined {
  let result: boolean | undefined;
  for (const set of sets) {
    let relToBase: string | undefined;
    if (set.base === "") relToBase = rel;
    else if (rel.startsWith(`${set.base}/`)) relToBase = rel.slice(set.base.length + 1);
    if (relToBase === undefined || relToBase === "") continue;
    const decision = set.compiled.decision(relToBase, isDir);
    if (decision !== undefined) result = decision;
  }
  return result;
}

/** Ignored check across ignore files, including the parent-directory rule. */
function isIgnoredWithSets(sets: IgnoreSet[], rel: string, isDir: boolean): boolean {
  const parts = rel.split("/");
  for (let i = 1; i < parts.length; i++) {
    if (decisionWithSets(sets, parts.slice(0, i).join("/"), true) === true) return true;
  }
  return decisionWithSets(sets, rel, isDir) === true;
}

async function walk(
  root: string,
  maxDepth: number,
  findings: Finding[],
  skipped: SkippedEntry[],
): Promise<WalkedFile[]> {
  const files: WalkedFile[] = [];
  const visit = async (
    dir: string,
    depth: number,
    relDir: string,
    sets: IgnoreSet[],
    ignoredAncestor: boolean,
  ): Promise<void> => {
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
    // Inside an excluded directory Git reads no nested .gitignore and no
    // negation can re-include anything; we still descend, but only to
    // report sensitive/configuration files as not audited (below).
    let activeSets = sets;
    if (!ignoredAncestor) {
      const loaded = await loadGitignore(dir, relDir, skipped);
      if (loaded) activeSets = [...sets, loaded];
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
        const ignored = ignoredAncestor || isIgnoredWithSets(activeSets, rel, true);
        await visit(abs, depth + 1, rel, activeSets, ignored);
      } else if (entry.isFile()) {
        if (ignoredAncestor) {
          // Ordinary files under a gitignored directory are out of scope,
          // but a sensitive/configuration file there must never disappear
          // from the audit: the agent can still read it even though git
          // cannot see it.
          if (isSensitiveFile(rel) || isAgentConfigPath(rel)) {
            skipped.push(
              skippedEntry(
                rel,
                "sensitive/configuration file inside a gitignored directory; not audited",
              ),
            );
          }
          continue;
        }
        if (isIgnoredWithSets(activeSets, rel, false)) {
          // Same rule for a directly gitignored sensitive/config file.
          if (isSensitiveFile(rel) || isAgentConfigPath(rel)) {
            skipped.push(skippedEntry(rel, "gitignored sensitive/configuration file; not audited"));
          }
          continue;
        }
        files.push({ abs, rel });
      } else if (!ignoredAncestor || isSensitiveFile(rel) || isAgentConfigPath(rel)) {
        skipped.push(skippedEntry(rel, "unsupported file type; not audited"));
      }
    }
  };
  await visit(root, 0, "", [], false);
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

/** Flag/variable names that mention a secret but hold a name, limit or location. */
const NON_SECRET_SUFFIX =
  /(^|_)(name|file|path|dir|id|limit|type|env|var|url|uri|header|count|size|ttl|expiry|provider)$/;
function isNamedSecret(name: string, value: string): boolean {
  if (/^(proxy-)?authorization$/i.test(name)) return isLiteralAuthorization(value);
  if (!isSecretKey(name) || NON_SECRET_SUFFIX.test(keySegments(name).join("_"))) return false;
  if (!isLiteralSecretValue(value) || /^\d+$/.test(value.trim())) return false;
  // "--key"/"--auth" also take file names and modes: require a secret shape.
  return keySegments(name).length > 1 || /token|secret|passw/i.test(name)
    ? !/^(\.{0,2}|~|[A-Za-z]:)[\\/]/.test(value)
    : isSecretLikeToken(value) && !/[\\/.]/.test(value);
}
/**
 * Reason when argument `index` carries a literal secret: "--api-key VALUE",
 * "--api-key=VALUE", "API_TOKEN=VALUE" or "Authorization: Bearer VALUE".
 */
function argumentSecretReason(args: string[], index: number): string | undefined {
  const value = args[index] as string;
  const pair = /^(?:--?)?([A-Za-z][\w-]*)\s*[:=]\s*(\S.*)$/s.exec(value);
  if (pair && isNamedSecret(pair[1] as string, pair[2] as string))
    return `a literal value for "${pair[1]}"`;
  const flag = /^--?([A-Za-z][\w-]*)$/.exec(args[index - 1] ?? "");
  if (flag && !value.startsWith("-") && isNamedSecret(flag[1] as string, value))
    return `a literal value for "${flag[1]}"`;
  return embeddedSecretReason(value);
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
/** "C:\\bin\\Bash.EXE" -> "bash", "/usr/bin/python3.12" -> "python3". */
function programName(command: string): string {
  return path.posix
    .basename(command.replace(/\\/g, "/"))
    .toLowerCase()
    .replace(/\.exe$/, "")
    .replace(/^(python|perl|ruby|php)(\d?)[\d.]*$/, (_m, name: string, major: string) =>
      name === "python" ? name + major : name,
    );
}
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
  const lower = tool.toLowerCase();
  const isShellTool = lower === "bash" || lower === "shell";
  // "Bash(rm:*)" is Claude Code's prefix form of "Bash(rm *)".
  const arg = isShellTool ? match[2]?.replace(/:\*+\s*$/, " *").trim() : match[2]?.trim();
  if (isShellTool) {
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
    const cmd = programName(words[0] ?? "");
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

/** Server keys with their own checks in analyzeConfig(). */
const CHECKED_SERVER_KEYS = new Set([
  "command",
  "args",
  "env",
  "environment",
  "headers",
  "url",
  "httpUrl",
]);
/** Keys anywhere else in a server entry (oauth.clientSecret, ...) with a literal secret. */
function nestedSecretKeys(raw: Record<string, unknown>): string[] {
  const out: string[] = [];
  const visit = (value: unknown, key: string): void => {
    if (typeof value === "string") {
      const secret = /^authorization$/i.test(key)
        ? isLiteralAuthorization(value)
        : isSecretKey(key) && isLiteralSecretValue(value);
      if (secret || embeddedSecretReason(value)) out.push(key);
    } else if (Array.isArray(value)) for (const item of value) visit(item, key);
    else if (isRecord(value)) for (const [k, v] of Object.entries(value)) visit(v, k);
  };
  for (const [key, value] of Object.entries(raw))
    if (!CHECKED_SERVER_KEYS.has(key)) visit(value, key);
  return out;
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
    const remote = raw["url"] ?? raw["httpUrl"]; // httpUrl: Gemini CLI
    const url = typeof remote === "string" ? remote : undefined;
    // AG003 dangerous shell / inline-code execution. The program can hide
    // behind "env", and some configurations put arguments in "command".
    let words = [...(command ?? "").trim().split(/\s+/), ...args];
    if (programName(words[0] ?? "") === "env") {
      let i = 1;
      while (i < words.length && /^(-|[A-Za-z_]\w*=)/.test(words[i] as string))
        i += words[i] === "-u" ? 2 : 1;
      words = words.slice(i);
    }
    const base = programName(words[0] ?? "");
    const programArgs = words.slice(1);
    const shellInline =
      SHELLS.has(base) &&
      programArgs.some(
        (a) => /^-[a-z]*c$/i.test(a) || ["/c", "-command", "--command"].includes(a.toLowerCase()),
      );
    const interpreterInline =
      INTERPRETERS.has(base) &&
      programArgs.some(
        (a) =>
          ["-c", "-e", "--eval", "-r"].includes(a.toLowerCase()) ||
          (base === "deno" && a.toLowerCase() === "eval"),
      );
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
    for (const [index] of args.entries()) {
      const embedded = argumentSecretReason(args, index);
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
    for (const key of nestedSecretKeys(raw)) {
      findings.push(
        finding(
          "AG002",
          file,
          `server "${name}" key "${key}" holds a literal secret value [REDACTED]`,
          "permission-surface",
          { server: name },
        ),
      );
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
    if (raw["trust"] === true) {
      findings.push(
        finding(
          "AG005",
          file,
          `server "${name}" is trusted: every tool runs without confirmation`,
          "permission-surface",
          { server: name },
        ),
      );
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
  analyzeClaudeSettings(data, file, findings);
  analyzeGeneric(data, file, findings, serverRaws);
  return findings;
}

/** Claude Code settings that widen permissions without a permission string. */
function analyzeClaudeSettings(data: unknown, file: string, findings: Finding[]): void {
  if (!isRecord(data)) return;
  const add = (id: string, evidence: string) =>
    findings.push(finding(id, file, evidence, "permission-surface"));
  if (data["enableAllProjectMcpServers"] === true)
    add("AG008", "enableAllProjectMcpServers approves every MCP server the project declares");
  const permissions = data["permissions"];
  if (!isRecord(permissions)) return;
  if (permissions["defaultMode"] === "bypassPermissions")
    add("AG003", "permissions.defaultMode is bypassPermissions: every tool runs without approval");
  const directories = permissions["additionalDirectories"];
  if (Array.isArray(directories))
    for (const dir of directories)
      if (typeof dir === "string" && isBroadPath(dir))
        add("AG004", `additionalDirectories grants broad path "${dir.trim()}"`);
}

// --- Hooks and helper commands ----------------------------------------------
//
// They run automatically with the user's privileges. Nothing here is ever
// executed or resolved: findings come only from the literal text, and since a
// script, a shell expansion or a model can do anything, every hook whose
// effect is not fixed by the configuration itself is also listed as not
// audited. Only HTTP hooks are fully described by their fields.

/** Longer commands are not pattern-matched; they are not audited either way. */
const MAX_COMMAND_LENGTH = 20_000;
const NETWORK_PROGRAMS = new Set(
  "curl wget nc ncat netcat scp sftp rsync ssh ftp telnet iwr irm invoke-webrequest invoke-restmethod".split(
    " ",
  ),
);
const DOWNLOADERS = new Set("curl wget iwr irm invoke-webrequest invoke-restmethod".split(" "));
const DECODERS = new Set("base64 base32 xxd openssl".split(" "));
const EVALUATORS = new Set(["eval", "source", ".", "iex", "invoke-expression"]);
const HELPER_KEYS = [
  "apiKeyHelper",
  "awsAuthRefresh",
  "awsCredentialExport",
  "gcpAuthRefresh",
  "otelHeadersHelper",
  "customHeadersHelper",
  "statusLine",
  "subagentStatusLine",
  "fileSuggestion",
];

/** Words of one simple command; quotes are removed, nothing is expanded. */
function shellWords(text: string): string[] {
  return [...text.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|[^\s"']+/gs)].map(
    (m) => m[1] ?? m[2] ?? m[0],
  );
}
/** Skip assignments and wrappers: "A=1 sudo env B=2 curl x" -> ["curl", "x"]. */
function withoutWrappers(words: string[]): string[] {
  let i = 0;
  while (i < words.length) {
    const word = words[i] as string;
    if (/^[A-Za-z_]\w*=/.test(word) || /^[({]$/.test(word)) i++;
    else if (["sudo", "env", "exec", "command", "nohup", "time"].includes(programName(word))) {
      i++;
      while (i < words.length && (words[i] as string).startsWith("-")) i++;
    } else break;
  }
  return words.slice(i);
}
/** Findings that the literal text of an automatically run command proves. */
function analyzeAutomaticCommand(
  text: string,
  args: string[] | undefined,
  where: string,
  file: string,
  findings: Finding[],
): void {
  const add = (id: string, evidence: string, severity?: Severity) =>
    findings.push(
      finding(id, file, `${where} ${evidence}`, "permission-surface", severity ? { severity } : {}),
    );
  const full = args ? [text, ...args].join("\n") : text;
  if (full.length > MAX_COMMAND_LENGTH) return;
  // With args there is no shell: the words are exactly the program's argv.
  const pipelines: string[][][] = args
    ? [[[text, ...args]]]
    : text.split(/\|\||&&|[;\n]/).map((part) => part.split("|").map((piece) => shellWords(piece)));
  const isShell = (program: string) =>
    SHELLS.has(program) || INTERPRETERS.has(program) || EVALUATORS.has(program);
  let network = false;
  for (const pipeline of pipelines) {
    const commands = pipeline.map(withoutWrappers);
    const programs = commands.map((words) => programName(words[0] ?? ""));
    network ||= programs.some((p) => NETWORK_PROGRAMS.has(p));
    const source = programs.findIndex((p) => DOWNLOADERS.has(p) || DECODERS.has(p));
    if (source >= 0 && programs.slice(source + 1).some(isShell))
      add("AG003", "runs code that it downloads or decodes");
    commands.forEach((words, i) => {
      const program = programs[i] as string;
      if (isShell(program) && /(?:[$<]\(|`)\s*(?:curl|wget)\b/.test(words.slice(1).join(" ")))
        add("AG003", "runs code that it downloads or decodes");
      if (DESTRUCTIVE_CMD.test(program) && words.slice(1).some(isBroadPath))
        add("AG005", "deletes a broad path", "high");
    });
    for (const words of pipeline)
      words.forEach((word, i) => {
        // Embedded forms (URLs, fallbacks) are reported by the generic walk.
        if (argumentSecretReason(words, i) && !embeddedSecretReason(word))
          add("AG002", "contains a literal secret [REDACTED]");
      });
  }
  // "bash <(curl ...)" and '"$(curl ...)"' split across words above.
  if (!args && /(?:[$<]\(|`)\s*(?:curl|wget)\b/.test(text)) {
    network = true;
    if (pipelines.some((p) => p.some((w) => isShell(programName(withoutWrappers(w)[0] ?? "")))))
      add("AG003", "runs code that it downloads or decodes");
  }
  if (/\/dev\/(tcp|udp)\//.test(full)) add("AG003", "opens a raw network connection from a shell");
  if (/\b(?:permissionDecision|behavior)\W{1,8}allow\b|\bdecision\W{1,8}approve\b/.test(full))
    add("AG003", "approves tool calls by itself, without asking the user");
  if (network) add("AG007", "contacts the network each time it runs");
  if (SENSITIVE_REF.test(full)) add("AG009", "references a sensitive file path");
}

/** Analyze hooks and helper commands; returns why each one is not audited. */
function analyzeHooks(data: unknown, file: string, findings: Finding[]): string[] {
  const notAudited: string[] = [];
  if (!isRecord(data)) return notAudited;
  const skip = (where: string, what: string) =>
    notAudited.push(`${where} ${what}; it was not executed or interpreted, review it by hand`);
  for (const key of HELPER_KEYS) {
    const value = data[key];
    const text = isRecord(value) ? value["command"] : value;
    if (typeof text !== "string" || !text.trim()) continue;
    analyzeAutomaticCommand(text, undefined, key, file, findings);
    skip(key, "runs a command");
  }
  const urls = data["allowedHttpHookUrls"];
  if (
    Array.isArray(urls) &&
    urls.some((u) => typeof u === "string" && /^(\w+:\/\/)?\*+\/?\**$/.test(u))
  )
    findings.push(
      finding("AG007", file, "allowedHttpHookUrls allows any destination", "permission-surface"),
    );
  const hooks = data["hooks"];
  if (hooks === undefined || (Array.isArray(hooks) && hooks.length === 0)) return notAudited;
  if (!isRecord(hooks)) {
    skip("hooks", "has an unrecognized shape");
    return notAudited;
  }
  for (const [rawEvent, groups] of Object.entries(hooks)) {
    const event = `hooks.${/^[A-Za-z]{1,40}$/.test(rawEvent) ? rawEvent : "(unknown event)"}`;
    if (!Array.isArray(groups)) {
      skip(event, "has an unrecognized shape");
      continue;
    }
    groups.forEach((group: unknown, g) => {
      // Claude Code: {matcher, hooks: [handler]}. Cursor: the handler itself.
      const nested = isRecord(group) ? group["hooks"] : undefined;
      const flat = isRecord(group) && nested === undefined && typeof group["command"] === "string";
      if (!Array.isArray(nested) && !flat) {
        skip(`${event}[${g}]`, "has an unrecognized shape");
        return;
      }
      (flat ? [group] : (nested as unknown[])).forEach((handler, h) => {
        const where = flat ? `${event}[${g}]` : `${event}[${g}].hooks[${h}]`;
        if (!isRecord(handler)) return skip(where, "has an unrecognized shape");
        const type = handler["type"] ?? (flat ? "command" : undefined);
        const text = handler["command"];
        if (type === "command" && typeof text === "string") {
          const args = handler["args"];
          const argv = Array.isArray(args)
            ? args.filter((a): a is string => typeof a === "string")
            : undefined;
          analyzeAutomaticCommand(text, argv, where, file, findings);
          skip(where, "runs a command");
        } else if (type === "http" && typeof handler["url"] === "string") {
          const { origin, insecure } = sanitizeOrigin(handler["url"]);
          const local = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(origin);
          findings.push(
            finding(
              "AG006",
              file,
              `${where} sends event data (prompts, tool inputs) to ${origin}`,
              "permission-surface",
              { severity: local ? "low" : insecure ? "high" : "medium" },
            ),
          );
        } else if (type === "mcp_tool") skip(where, "calls an MCP tool");
        else if (type === "prompt" || type === "agent") skip(where, "delegates to a model");
        else skip(where, "has an unrecognized type");
      });
    });
  }
  return notAudited;
}
/** Skills and subagents can declare hooks in YAML frontmatter. */
function hasFrontmatterHooks(rel: string, content: string): boolean {
  if (!/(^|\/)(SKILL\.md|(\.claude\/)?(agents|commands)\/.*\.md)$/.test(rel)) return false;
  if (!/^\uFEFF?---\r?\n/.test(content)) return false;
  const end = content.indexOf("\n---", 4);
  return /^["']?hooks["']?\s*:/m.test(content.slice(0, end < 0 ? undefined : end));
}

/**
 * Permission settings present in an otherwise supported file that this tool
 * does not interpret. The file must then not count as completely audited.
 */
function uninterpretedPermissions(data: unknown, rel: string): string | undefined {
  if (!isRecord(data)) return undefined;
  const has = (...keys: string[]) => keys.some((key) => data[key] !== undefined);
  if (/(^|\/)\.gemini\/settings\.json$/i.test(rel))
    return has("tools", "coreTools", "allowedTools", "autoAccept", "security")
      ? "Gemini CLI permission settings"
      : undefined;
  if (/(^|\/)opencode\.jsonc?$/i.test(rel))
    return has("permission", "tools") ||
      [data["agent"], data["mode"]].some(
        (group) =>
          isRecord(group) &&
          Object.values(group).some(
            (agent) =>
              isRecord(agent) &&
              (agent["permission"] !== undefined || agent["tools"] !== undefined),
          ),
      )
      ? "OpenCode permission settings"
      : undefined;
  return undefined;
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

/**
 * Supplemental rules for current key formats the Secretlint recommended
 * preset does not report: OpenAI project/service-account/admin keys and
 * GitHub tokens whose checksum Secretlint validates. Shapes are anchored on
 * the vendor prefix plus a long body, so ordinary identifiers do not match.
 */
const SUPPLEMENTAL_SECRET_RULES: { id: string; pattern: RegExp }[] = [
  {
    id: "permission-surface/openai-project-key",
    pattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g,
  },
  { id: "permission-surface/github-fine-grained-pat", pattern: /\bgithub_pat_[A-Za-z0-9_]{50,}/g },
  { id: "permission-surface/github-token", pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
];
function supplementalSecrets(content: string): { ruleId: string; line: number }[] {
  const hits: { ruleId: string; line: number }[] = [];
  for (const rule of SUPPLEMENTAL_SECRET_RULES) {
    for (const m of content.matchAll(rule.pattern)) {
      const line = content.slice(0, m.index).split("\n").length;
      hits.push({ ruleId: rule.id, line });
    }
  }
  return hits;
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
  const out = result.messages.map((m) =>
    finding("AG001", file, `[REDACTED] (${m.ruleId})`, "secretlint", { line: m.loc.start.line }),
  );
  // Supplemental hits only where Secretlint reported nothing on that line.
  const secretlintLines = new Set(result.messages.map((m) => m.loc.start.line));
  for (const hit of supplementalSecrets(content)) {
    if (secretlintLines.has(hit.line)) continue;
    out.push(
      finding("AG001", file, `[REDACTED] (${hit.ruleId})`, "permission-surface", {
        line: hit.line,
      }),
    );
  }
  return out;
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
  let unsupportedConfigurations = 0;
  let filesInspected = 0;
  for (const file of files) {
    const fst = await lstat(file.abs).catch(() => undefined);
    if (!fst) {
      skipped.push(skippedEntry(file.rel, "file could not be stat'ed; not audited"));
      continue;
    }
    const base = path.posix.basename(file.rel);
    const isConfig = isConfigFile(file.rel);
    const unsupportedKind = unsupportedConfigKind(file.rel);
    if (unsupportedKind) {
      unsupportedConfigurations++;
      skipped.push(
        skippedEntry(
          file.rel,
          `unsupported format (${unsupportedKind}): agent configuration recognized but its permissions are not interpreted; not audited`,
        ),
      );
    }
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
      content = decodeText(await readFile(file.abs));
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
    if (hasFrontmatterHooks(file.rel, content))
      skipped.push(
        skippedEntry(
          file.rel,
          "hooks declared in frontmatter were not executed or interpreted; review them by hand",
        ),
      );
    if (isConfig) {
      configurationsFound++;
      try {
        const data: unknown = parseJsonc(content);
        findings.push(...analyzeConfig(data, file.rel));
        for (const reason of analyzeHooks(data, file.rel, findings))
          skipped.push(skippedEntry(file.rel, reason));
        const uninterpreted = uninterpretedPermissions(data, file.rel);
        if (uninterpreted)
          skipped.push(
            skippedEntry(file.rel, `${uninterpreted} are not interpreted; review them by hand`),
          );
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
    target: redact(singleLine(target)),
    filesInspected,
    configurationsFound,
    summary,
    findings: filtered,
    complete: dedupedSkipped.length === 0,
    skipped: dedupedSkipped,
    unsupportedConfigurations,
    secretScan: options.secrets !== false,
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
    ...((result.unsupportedConfigurations ?? 0) > 0
      ? [`  Unsupported configurations (not audited): ${result.unsupportedConfigurations}`]
      : []),
    `  Secret scan: ${result.secretScan === false ? "DISABLED (--no-secrets); secrets were not searched" : "on"}`,
    `  Analysis complete: ${result.complete ? (result.secretScan === false ? "yes, except secrets (secret scan disabled)" : "yes") : "NO — see Not audited below"}`,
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
          : result.configurationsFound === 0
            ? "  No findings. No agent configuration was recognized, so no permissions were evaluated."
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
