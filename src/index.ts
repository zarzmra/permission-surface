import { lstat, readFile, readdir, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { compileGitignore, type CompiledGitignore, type WorkBudget } from "./gitignore.js";
import { trackedFiles } from "./git-index.js";

export {
  compileGitignore,
  parseGitignore,
  type CompiledGitignore,
  type GitignoreUnsupportedRule,
} from "./gitignore.js";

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
  return text.replace(
    // eslint-disable-next-line no-control-regex -- matching control characters is the point
    /[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    "\uFFFD",
  );
}

/** Long enough for any real name; keeps output and redaction time bounded. */
const MAX_SHOWN = 2000;
/** One safe line for the report: shortened, without control characters or secrets. */
export function display(text: string): string {
  // Cut at a space: half a secret might no longer look like one.
  const short =
    text.length > MAX_SHOWN ? `${text.slice(0, MAX_SHOWN).replace(/\S*$/, "")}[truncated]` : text;
  return redact(singleLine(short));
}

export function redact(text: string): string {
  return text
    .replace(/([a-z][a-z0-9+.-]{0,30}:\/\/)[^\s/@:]*:[^\s/@]+@/gi, "$1[REDACTED]@")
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

/** Where to find a secret, not the secret: %VAR%, $env:VAR, op://vault/item. */
const SECRET_REFERENCE =
  /^(%\w+%|\$env:\w+|(env|file|cmd|keychain|keyring|vault|secretref):\S+|(op|vault|bws|doppler|gcp-sm|aws-sm):\/\/\S+)$/i;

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
    file: display(file),
    evidence: display(evidence),
    source,
    remediation: rule.remediation,
    ...(extra.line ? { line: extra.line } : {}),
    ...(extra.server ? { server: display(extra.server) } : {}),
  };
}
function skippedEntry(file: string, reason: string): SkippedEntry {
  return { file: display(file), reason: display(reason) };
}
function isConfigFile(rel: string): boolean {
  const base = path.posix.basename(rel);
  return (
    CONFIG_NAMES.has(base) ||
    // Only JSON files there: .cursor/rules/*.mdc and similar are plain text.
    /(^|\/)\.(cursor|vscode)\/.*\.jsonc?$/i.test(rel) ||
    /(^|\/)hooks\/hooks\.json$/.test(rel) || // Claude Code plugin hooks
    /(^|\/)\.claude-plugin\/(plugin|marketplace)\.json$/.test(rel) ||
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
  if (base === ".lsp.json" || /(^|\/)monitors\/monitors\.json$/.test(lower))
    return "Claude Code plugin commands";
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
/** Skills, commands and subagents: Markdown that can carry hooks and permissions. */
function isAgentMarkdown(rel: string): boolean {
  return /(^|\/)(SKILL\.md|(agents|commands)\/.*\.md)$/.test(rel);
}
function isAgentConfigPath(rel: string): boolean {
  return (
    isConfigFile(rel) ||
    unsupportedConfigKind(rel) !== undefined ||
    /(^|\/)SKILL\.md$/.test(rel) ||
    (isAgentMarkdown(rel) && /(^|\/)\.claude\//.test(rel))
  );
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

interface WalkedFile {
  abs: string;
  rel: string;
}

interface IgnoreSet {
  /** POSIX directory (relative to the scanned root) holding the .gitignore. */
  base: string;
  compiled: CompiledGitignore;
}

/** Far above real files; bounds the time a hostile one can take. */
const MAX_GITIGNORE_BYTES = 256 * 1024;
/** Comparisons for a whole scan: several seconds, far above real projects. */
const MAX_GITIGNORE_WORK = 1_000_000_000;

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
  budget: WorkBudget,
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
  if (st.size > MAX_GITIGNORE_BYTES) {
    skipped.push(
      skippedEntry(
        rel,
        `.gitignore exceeds the ${MAX_GITIGNORE_BYTES}-byte limit; its rules were not applied`,
      ),
    );
    return undefined;
  }
  let text: string;
  try {
    text = await readFile(abs, "utf8");
  } catch {
    skipped.push(skippedEntry(rel, ".gitignore could not be read; its rules were not applied"));
    return undefined;
  }
  const compiled = compileGitignore(text, budget);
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

/**
 * Path used to recognize configuration files. It includes the name of the
 * directory above, so that scanning ".codex" itself, or a single file in
 * ".gemini", is recognized like scanning the project.
 */
function locationOf(root: string, rel: string): string {
  return path.posix.join(path.basename(root), rel);
}

async function walk(
  root: string,
  maxDepth: number,
  findings: Finding[],
  skipped: SkippedEntry[],
): Promise<WalkedFile[]> {
  const files: WalkedFile[] = [];
  const budget: WorkBudget = { left: MAX_GITIGNORE_WORK };
  // Git shows a committed file whatever .gitignore says.
  const tracked = await trackedFiles(root);
  const mustBeReported = (rel: string) =>
    isSensitiveFile(rel) || isAgentConfigPath(locationOf(root, rel));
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
      const loaded = await loadGitignore(dir, relDir, skipped, budget);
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
        // A skill may be called "build": inside .claude names mean nothing.
        const inAgentDirectory = /(^|\/)\.(claude|cursor|gemini)\//.test(locationOf(root, rel));
        if (
          IGNORED_DIRS.has(entry.name) &&
          !(inAgentDirectory && !/^(node_modules|\.git)$/.test(entry.name))
        )
          continue;
        // Ancestors were decided on the way down.
        const ignored = ignoredAncestor || decisionWithSets(activeSets, rel, true) === true;
        await visit(abs, depth + 1, rel, activeSets, ignored);
      } else if (entry.isFile()) {
        if (tracked.has(rel)) {
          files.push({ abs, rel });
          continue;
        }
        if (ignoredAncestor) {
          // Ordinary files under a gitignored directory are out of scope,
          // but a sensitive/configuration file there must never disappear
          // from the audit: the agent can still read it even though git
          // cannot see it.
          if (mustBeReported(rel)) {
            skipped.push(
              skippedEntry(
                rel,
                "sensitive/configuration file inside a gitignored directory; not audited",
              ),
            );
          }
          continue;
        }
        if (decisionWithSets(activeSets, rel, false) === true) {
          // Same rule for a directly gitignored sensitive/config file.
          if (mustBeReported(rel)) {
            skipped.push(skippedEntry(rel, "gitignored sensitive/configuration file; not audited"));
          }
          continue;
        }
        files.push({ abs, rel });
      } else if (!ignoredAncestor || mustBeReported(rel)) {
        skipped.push(skippedEntry(rel, "unsupported file type; not audited"));
      }
    }
  };
  await visit(root, 0, "", [], false);
  if (budget.left <= 0)
    skipped.push(
      skippedEntry(".gitignore", "rules take too long to match; the rest of the scan ignored them"),
    );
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
export function extractServers(data: unknown, file = ""): ServerEntry[] {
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
  // Plugins may write .mcp.json without the "mcpServers" level.
  if (out.length === 0 && isRecord(data) && /^\.?mcp\.json$/.test(path.posix.basename(file)))
    addMap(data, true);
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
      /^(token|secret|credentials?|passphrase|apikey|\w*password|passwd)$/.test(s),
    ) ||
    /(^|_)(api_key|private_key|access_key|client_secret)($|_)/.test(joined) ||
    /_(pat|pass|pwd)$/.test(joined)
  );
}
function isEnvRefOnly(value: string): boolean {
  return ENV_REF_ONLY.test(value.trim());
}
function isLiteralSecretValue(value: string): boolean {
  const v = value.trim();
  if (v.length < 8) return false;
  if (isEnvRefOnly(v)) return false;
  // "${VAR}rest": the rest can be the secret, or only a suffix.
  if (v.startsWith("${") || v.startsWith("{env:"))
    return isSecretLikeToken(
      v
        .replace(/\$?\{[^}]*\}/g, "")
        .replace(/[/:.]/g, " ")
        .trim(),
    );
  if (PLACEHOLDER.test(v) || SECRET_REFERENCE.test(v)) return false;
  return true;
}
/** ${VAR:-literal} style fallback where the literal is a real embedded value. */
function hasLiteralFallback(value: string): boolean {
  const re = /\$\{([A-Za-z_][A-Za-z0-9_]*)\s*(?::[-=+?]|[-=+?])\s*([^}]+)\}/g;
  // Nothing after the last "}" can match, and searching it would be quadratic.
  const text = value.slice(0, value.lastIndexOf("}") + 1);
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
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
  for (const m of value.matchAll(/[a-z][a-z0-9+.-]{0,30}:\/\/([^\s/@:]*)(?::([^\s/@]+))?@/gi)) {
    const [, user = "", password] = m;
    if (password ? !/^[${]/.test(password) : isSecretLikeToken(user)) return true;
  }
  return false;
}
/** "Server=db;Password=value;" */
function hasConnectionStringSecret(value: string): boolean {
  return (
    value.includes(";") &&
    value.split(";").some((part) => {
      const at = part.indexOf("=");
      return (
        at > 0 && at < 100 && isNamedSecret(part.slice(0, at).trim(), part.slice(at + 1), true)
      );
    })
  );
}
function hasQuerySecret(value: string): boolean {
  for (const m of value.matchAll(/[?&]([\w.-]{1,100})=([^&\s"'#]+)/g)) {
    const [, name, v] = m as unknown as [string, string, string];
    if (isNamedSecret(name, v, true)) return true;
    if (!/^(password|passwd|token|api[_-]?key|secret|access[_-]?token)$/i.test(name)) continue;
    if (v.length >= 4 && !/^[${]/.test(v) && !PLACEHOLDER.test(v)) return true;
  }
  return false;
}
/** Returns a short reason when a config string embeds a literal secret. */
function embeddedSecretReason(value: string): string | undefined {
  if (hasLiteralFallback(value)) return "an environment reference with a literal fallback value";
  if (hasUrlUserinfo(value)) return "a URL with an embedded password";
  if (hasQuerySecret(value)) return "a URL query parameter holding a literal secret";
  if (hasConnectionStringSecret(value)) return "a connection string with a literal secret";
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

function isLiteralCookie(value: string): boolean {
  return value.split(";").some((part) => isLiteralSecretValue(part.slice(part.indexOf("=") + 1)));
}

/** Names that mention a secret but hold a name, limit, location or mode. */
const NON_SECRET_SUFFIX =
  /(^|_)(name|file|path|dir|id|limit|type|env|var|url|uri|header|count|size|ttl|expiry|provider|store|helper|manager|mode|method|endpoint|scopes?|audience|issuer|algorithm|format|length|policy|command|cmd|source)$/;
/** Keys that identify something else than an account. */
const ORDINARY_KEY =
  /(^|_)(public|primary|foreign|partition|sort|cache|idempotency|host|ssh|shortcut|map|object|bucket)_key$/;
/**
 * Whether `value`, stored under `name`, is a literal secret. Command line
 * flags and URL parameters are more ambiguous than configuration keys:
 * "--key" is often a file, "--max-token" a number.
 */
function isNamedSecret(name: string, value: string, ambiguous = false): boolean {
  if (/^(proxy-)?authorization$/i.test(name)) return isLiteralAuthorization(value);
  if (!isLiteralSecretValue(value)) return false;
  const joined = keySegments(name).join("_");
  const v = value.trim();
  const generated = isSecretLikeToken(v) && !/[\\/\s:.]/.test(v);
  // "tokenUrl" holds a location, but AWS_ACCESS_KEY_ID is worth reporting.
  if (NON_SECRET_SUFFIX.test(joined)) return isSecretKey(name) && generated;
  if (/^(ctrl|cmd|alt|shift|meta|win)\+/i.test(v)) return false; // a keyboard shortcut
  if (/^(\.{1,2}|~|[A-Za-z]:)[\\/]/.test(v) || (v.startsWith("/") && !isSecretLikeToken(v)))
    return false; // a location
  if (ambiguous && /^\d+$/.test(v)) return false;
  if (ambiguous && /^(key|auth)$/.test(joined)) return generated;
  if (isSecretKey(name)) return true;
  // OPENAI_KEY, SERVICE_ROLE_KEY; but also names of files and columns.
  return /_key$/.test(joined) && !ORDINARY_KEY.test(joined) && generated;
}
/**
 * Reason when argument `index` carries a literal secret: "--api-key VALUE",
 * "--api-key=VALUE", "API_TOKEN=VALUE", "--env=API_KEY=VALUE" or
 * "Authorization: Bearer VALUE".
 */
function argumentSecretReason(args: string[], index: number): string | undefined {
  const value = args[index] as string;
  let rest = value;
  for (let depth = 0; depth < 3; depth++) {
    const pair =
      /^(?:--?)?([A-Za-z][\w-]{0,100})\s*[:=]\s*(\S.*)$/s.exec(rest) ??
      /^--?([A-Za-z][\w-]{0,100})\s+(\S.*)$/s.exec(rest);
    if (!pair) break;
    if (isNamedSecret(pair[1] as string, pair[2] as string, true))
      return `a literal value for "${pair[1]}"`;
    rest = pair[2] as string;
  }
  const flag = /^--?([A-Za-z][\w-]*)$/.exec(args[index - 1] ?? "");
  if (flag && !value.startsWith("-") && isNamedSecret(flag[1] as string, value, true))
    return `a literal value for "${flag[1]}"`;
  const login = flag && /^(u|user)$/.test(flag[1] as string) && /^[^\s:]+:(\S+)$/.exec(value);
  if (login && isLiteralSecretValue(login[1] as string) && !/^\d+$/.test(login[1] as string))
    return `a literal password for "${flag[1]}"`;
  return embeddedSecretReason(value);
}

// --- Permission-string analysis (grant context only) ------------------------

const SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ash",
  "ksh",
  "fish",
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
const DESTRUCTIVE_CMD =
  /^(rm|rmdir|rd|del|erase|drop|mkfs|dd|shred|truncate|format|remove-item|clear-content)$/i;
const EVALUATORS = new Set(["eval", "source", ".", "iex", "invoke-expression"]);
/** Programs that run the command given in their arguments. */
const WRAPPERS = new Set(
  "sudo doas env exec command nohup time timeout nice ionice setsid stdbuf xargs watch busybox npx bunx uvx pipx".split(
    " ",
  ),
);
/** Wrapper options that take the next word as their value. */
const WRAPPER_VALUE_OPTIONS =
  /^(-[ugpCnIPLsk]|--(unset|chdir|user|group|package|adjustment|max-args|max-procs|signal|kill-after))$/;

/** Words of one simple command; quotes are removed, nothing is expanded. */
function shellWords(text: string): string[] {
  return [...text.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|[^\s"']+/gs)].map(
    (m) => m[1] ?? m[2] ?? m[0],
  );
}
/** Skip assignments and wrappers: "A=1 sudo env B=2 curl x" -> ["curl", "x"]. */
function withoutWrappers(words: string[]): string[] {
  let rest = words;
  for (let guard = 0; guard < 20; guard++) {
    let i = 0;
    while (i < rest.length && /^([A-Za-z_]\w*=.*|[({])$/s.test(rest[i] as string)) i++;
    const wrapper = programName(rest[i] ?? "");
    if (!WRAPPERS.has(wrapper)) return rest.slice(i);
    // "command -v name" only looks the name up.
    if (wrapper === "command" && /^-[vV]/.test(rest[i + 1] ?? "")) return rest.slice(i);
    i++;
    let split: string[] | undefined;
    for (; i < rest.length; i++) {
      const word = rest[i] as string;
      const text = /^(?:-S|--split-string=?)(.*)$/s.exec(word);
      if (wrapper === "env" && text) {
        split = shellWords(text[1] || (rest[++i] ?? ""));
        i++;
        break;
      }
      if (WRAPPER_VALUE_OPTIONS.test(word)) i++;
      else if (!/^(-.*|[A-Za-z_]\w*=.*|\d+(\.\d+)?[smhd]?)$/s.test(word)) break;
    }
    rest = [...(split ?? []), ...rest.slice(i)];
  }
  return rest;
}

/** Options before the first operand that run code given on the command line. */
const INLINE_CODE: [program: RegExp, option: RegExp, takesValue: RegExp][] = [
  [/^cmd$/, /^\/[ckr]/i, /^$/],
  // PowerShell accepts any unambiguous prefix of -Command and -EncodedCommand.
  [/^(pwsh|powershell)$/, /^[-/]{1,2}(c|co\w*|e|ec|en\w*)$/i, /^[-/](?!no|f|sta|mta)\w+$/i],
  [/^python\d?$/, /^-[a-zA-Z]*c/, /^-[WX]$/],
  [/^(node|bun)$/, /^(-[ep]|-pe|--(eval|print)(=.*)?)$/s, /^(-[rC]|--(require|import|loader))$/],
  [/^deno$/, /^eval$/, /^$/],
  [/^perl$/, /^-[lnpaiwsTtcF0-9]*[eE]/, /^-I$/],
  [/^ruby$/, /^-[lnpaw0-9]*e/, /^-[IrC]$/],
  [/^php$/, /^(-[rBRE]|--(run|process-\w+))$/, /^-[dcz]$/],
];
const SHELL_INLINE = [/^(-[a-zA-Z]*c[a-zA-Z]*|--command)$/, /^([-+][oO]|--(rc|init-)file)$/];
/**
 * Whether a permission rule for an interpreter leaves the code open: a
 * wildcard up to the script ("node *"), inline code, or no arguments at all.
 * "node build.js *" and "python -m pytest *" run something known.
 */
function leavesCodeOpen(words: string[]): boolean {
  const [first = "", ...args] = words;
  if (first.includes("*") || args.length === 0 || runsInlineCode(words)) return true;
  const program = programName(first);
  const takesValue = INLINE_CODE.find(([name]) => name.test(program))?.[2] ?? SHELL_INLINE[1];
  for (let i = 0; i < args.length; i++) {
    const word = args[i] as string;
    if (word.includes("*")) return true;
    if (takesValue?.test(word)) i++;
    else if (/^(deno|bun)$/.test(program) && /^(run|x|exec|serve)$/.test(word)) continue;
    else if (!word.startsWith("-")) return false;
  }
  return false;
}
/** Whether a program is started with its code in the arguments. */
function runsInlineCode(words: string[]): "shell" | "interpreter" | undefined {
  const [first, ...args] = withoutWrappers(words);
  const program = programName(first ?? "");
  const shell = SHELLS.has(program);
  const [option, takesValue] =
    INLINE_CODE.find(([name]) => name.test(program))?.slice(1) ?? (shell ? SHELL_INLINE : []);
  if (!option || !takesValue) return undefined;
  for (let i = 0; i < args.length; i++) {
    const word = args[i] as string;
    if (option.test(word)) return shell ? "shell" : "interpreter";
    if (takesValue.test(word)) i++;
    // A script or module: what follows are its own arguments.
    else if (!/^[-+/]/.test(word) || /^(--|-m|-f(ile)?)$/i.test(word) || word.startsWith("/usr"))
      return undefined;
  }
  return undefined;
}

/** `/\*+$/` takes quadratic time on a long run of stars that is not at the end. */
function withoutTrailingStars(text: string): string {
  let end = text.length;
  while (text[end - 1] === "*") end--;
  return text.slice(0, end);
}
const SYSTEM_DIRECTORY =
  /^\/(home|Users|root|etc|usr|var|opt|bin|sbin|lib|boot|dev|proc|sys|srv|mnt|media|Library|System|Applications)$/;
export function isBroadPath(value: string): boolean {
  let base = value.trim().replace(/\\/g, "/");
  // Without the final "/**", "/*" and "/", however many there are.
  for (;;) {
    const stars = withoutTrailingStars(base);
    if (stars !== base && !stars.endsWith("/")) break;
    const next = stars.endsWith("/") ? stars.slice(0, -1) : stars;
    if (next === base) break;
    base = next;
  }
  return (
    ["", "~", "$HOME", "${HOME}", "*", "**"].includes(base) ||
    /^\.\.(\/\.\.)*$/.test(base) ||
    SYSTEM_DIRECTORY.test(base) ||
    /^\/(home|Users)\/[^/]+$/.test(base) || // a home directory itself
    /^[A-Za-z]:(\/Users(\/[^/]+)?|\/Windows)?$/i.test(base)
  );
}
/**
 * The same for Read/Edit/Write rules of Claude Code, where "//etc" is an
 * absolute path and "/src" starts at the project.
 */
function isBroadPathRule(rule: string): boolean {
  if (rule.startsWith("//")) {
    const absolute = rule.slice(1);
    return (
      isBroadPath(absolute) || /^\/(etc|root|boot|bin|sbin|dev|proc|sys|System)\//.test(absolute)
    );
  }
  // "/lib/**" is the project's own directory. Home directories are reported:
  // written with one slash they are usually meant to be absolute.
  return isBroadPath(rule) && !/^\/(?!(home|Users|root|etc)(\/|$))[^/*]/.test(rule);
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
  const isShellTool = lower === "bash" || lower === "shell" || lower === "powershell";
  // "Bash(rm:*)" is Claude Code's prefix form of "Bash(rm *)".
  const arg = isShellTool ? match[2]?.replace(/:\*+\s*$/, " *").trim() : match[2]?.trim();
  if (isShellTool) {
    const add = (id: string, evidence: string) =>
      findings.push(finding(id, file, evidence, "permission-surface", extra));
    const name = lower === "powershell" ? "PowerShell" : "Bash";
    if (arg === undefined || /^\**$/.test(arg))
      return void add("AG003", `unrestricted ${name} permission granted`);
    if (/[;&|`]|\$\(/.test(arg.replace(/\d*>&\d?|&>/g, ">")))
      return void add("AG003", `${name} permission allows shell operators / command substitution`);
    const words = arg.split(/\s+/);
    if (["sudo", "doas"].includes(withoutTrailingStars(programName(words[0] as string))))
      return void add("AG003", `${name} permission grants sudo execution`);
    // "env *" and "npx *" run any command; "npx prettier *" only prettier.
    const inner = withoutWrappers(words);
    const first = inner[0] ?? "*";
    // "Bash(bash*)" is broader than "Bash(bash *)"; "Bash(ba*)" even more.
    const prefix = programName(withoutTrailingStars(first));
    const open = first.endsWith("*");
    const covers = (programs: Iterable<string>) =>
      [...programs].some((p) => p === prefix || (open && p.startsWith(prefix)));
    const hasWildcard = inner.some((w) => w.includes("*"));
    if (DESTRUCTIVE_CMD.test(prefix) && (hasWildcard || inner.length > 1))
      add("AG005", `destructive command permission "${name}(${prefix} ...)" granted`);
    else if (
      (covers(SHELLS) || covers(INTERPRETERS) || covers(EVALUATORS)) &&
      leavesCodeOpen(inner)
    )
      add(
        "AG003",
        prefix === ""
          ? `${name} permission grants any command via "${programName(words[0] as string)}"`
          : `${name} permission grants shell/interpreter execution via "${prefix}"`,
      );
    else if (open && [...WRAPPERS].some((p) => p === prefix))
      add("AG003", `${name} permission grants any command via "${prefix}"`);
    else if ((prefix === "curl" || prefix === "wget") && hasWildcard)
      add("AG007", `${name} permission grants unrestricted network download via "${prefix}"`);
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
    if (isBroadPathRule(arg)) {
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
      if (isNamedSecret(key, value) || embeddedSecretReason(value)) out.push(key);
    } else if (Array.isArray(value)) for (const item of value) visit(item, key);
    else if (isRecord(value)) for (const [k, v] of Object.entries(value)) visit(v, k);
  };
  for (const [key, value] of Object.entries(raw))
    if (!CHECKED_SERVER_KEYS.has(key)) visit(value, key);
  return out;
}

export function analyzeConfig(source: unknown, file: string): Finding[] {
  const { data } = shortenValues(source);
  const findings: Finding[] = [];
  const servers = extractServers(data, file);
  const serverRaws = new Set<object>(servers.map((s) => s.raw));
  for (const { name, raw } of servers) {
    const commandRaw = raw["command"];
    const command =
      typeof commandRaw === "string"
        ? commandRaw
        : Array.isArray(commandRaw) && typeof commandRaw[0] === "string"
          ? commandRaw[0]
          : undefined;
    const strings = (list: unknown[]) => list.filter((a): a is string => typeof a === "string");
    const args: string[] = [
      ...(Array.isArray(raw["args"]) ? strings(raw["args"]) : []),
      ...(typeof raw["args"] === "string" ? shellWords(raw["args"]) : []),
      ...(Array.isArray(commandRaw) ? strings(commandRaw.slice(1)) : []),
    ];
    const env = [raw["env"], raw["environment"]].flatMap((v) =>
      isRecord(v) ? Object.entries(v) : [],
    );
    const headers = isRecord(raw["headers"]) ? raw["headers"] : {};
    const urls = strings([raw["url"], raw["httpUrl"]]); // httpUrl: Gemini CLI
    // Some configurations put the arguments in "command"; others a path
    // with spaces. Neither is run, so try both readings.
    const commandWords = shellWords(command ?? "");
    const words = [...commandWords, ...args];
    // AG003 dangerous shell / inline-code execution.
    const inline = runsInlineCode(words) ?? runsInlineCode([command ?? "", ...args]);
    if (inline || (command && /[;&|`]|\$\(/.test(command))) {
      findings.push(
        finding(
          "AG003",
          file,
          inline === "interpreter"
            ? `server "${name}" runs inline code through an interpreter`
            : `server "${name}" runs through a shell`,
          "permission-surface",
          { server: name },
        ),
      );
    }
    // AG002 literal secrets in env, headers, args, and the server URL.
    for (const [key, value] of env) {
      if (typeof value !== "string") continue;
      const embedded = embeddedSecretReason(value);
      if (isNamedSecret(key, value)) {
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
      if (/^(proxy-)?authorization$/i.test(key) && isLiteralAuthorization(value)) {
        findings.push(
          finding(
            "AG002",
            file,
            `server "${name}" has a literal ${key} header value [REDACTED]`,
            "permission-surface",
            { server: name },
          ),
        );
      } else if (isNamedSecret(key, value) || (/^cookie$/i.test(key) && isLiteralCookie(value))) {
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
    for (const [index] of words.entries()) {
      const embedded = argumentSecretReason(words, index);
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
    for (const url of urls) {
      const embedded = embeddedSecretReason(url);
      if (!embedded) continue;
      findings.push(
        finding(
          "AG002",
          file,
          `server "${name}" URL contains ${embedded} [REDACTED]`,
          "permission-surface",
          { server: name },
        ),
      );
    }
    // AG004 broad filesystem / AG008 escape / AG009 sensitive refs in args+env values
    for (const value of [...commandWords.slice(1), ...args, ...strings(env.map(([, v]) => v))]) {
      // An empty value or DEBUG="*" is not a path.
      if (value.trim() && !/^\*+$/.test(value.trim()) && isBroadPath(value)) {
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
    for (const url of urls) {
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
  for (const key of ["chat.tools.autoApprove", "chat.tools.global.autoApprove"])
    if (data[key] === true)
      findings.push(
        finding("AG003", file, `${key} approves every tool call in VS Code`, "permission-surface"),
      );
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
      if (typeof dir === "string") {
        if (isBroadPath(dir))
          add("AG004", `additionalDirectories grants broad path "${dir.trim()}"`);
        if (SENSITIVE_REF.test(dir))
          add("AG009", "additionalDirectories grants a sensitive directory");
      }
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
  for (const { name, raw } of extractServers(data, file)) {
    const helper = raw["headersHelper"];
    if (typeof helper !== "string" || !helper.trim()) continue;
    const where = `server "${name}" headersHelper`;
    analyzeAutomaticCommand(helper, undefined, where, file, findings);
    skip(where, "runs a command");
  }
  if (/(^|\/)\.?(plugin|marketplace)\.json$/.test(file)) {
    for (const key of ["lspServers", "monitors"])
      if (data[key] !== undefined) skip(key, "starts commands");
    if (data["mcpServers"] !== undefined && !isRecord(data["mcpServers"]))
      skip("mcpServers", "points at other files");
    const plugins = data["plugins"];
    if (Array.isArray(plugins))
      plugins.forEach((plugin, i) => {
        for (const reason of analyzeHooks(plugin, file, findings))
          notAudited.push(`plugins[${i}].${reason}`);
      });
  }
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
      const flat = isRecord(group) && typeof group["command"] === "string";
      if (!Array.isArray(nested) && !flat) {
        skip(`${event}[${g}]`, "has an unrecognized shape");
        return;
      }
      const handlers: [string, unknown][] = Array.isArray(nested)
        ? nested.map((handler: unknown, h) => [`${event}[${g}].hooks[${h}]`, handler])
        : [];
      if (flat) handlers.push([`${event}[${g}]`, group]);
      handlers.forEach(([where, handler]) => {
        if (!isRecord(handler)) return skip(where, "has an unrecognized shape");
        const type = handler["type"] ?? (handler === group ? "command" : undefined);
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
          skip(where, "obeys the server's reply, which can decide on tool calls");
        } else if (type === "mcp_tool") skip(where, "calls an MCP tool");
        else if (type === "prompt" || type === "agent") skip(where, "delegates to a model");
        else skip(where, "has an unrecognized type");
      });
    });
  }
  return notAudited;
}
/** Longer values are not matched against patterns; the audit is then incomplete. */
const MAX_VALUE_LENGTH = 10_000;
/**
 * Skills, commands and subagents declare permissions in YAML frontmatter.
 * Only "key: value" lines with plain keys are read. Any other line at the
 * first level could hide a key from this reader and not from a real YAML
 * parser, so it makes the audit incomplete. Returns what was not interpreted.
 */
function analyzeFrontmatter(
  location: string,
  rel: string,
  content: string,
  findings: Finding[],
): string[] {
  if (!isAgentMarkdown(location)) return [];
  const notAudited = new Set<string>();
  // Claude Code runs !`command` in skills and commands when they are loaded.
  const commands = [...content.matchAll(/(?:^|\s)!`([^`\n]{1,2000})`/g)].slice(0, 100);
  for (const [, text] of commands) {
    analyzeAutomaticCommand(text as string, undefined, "a !`command`", rel, findings);
    notAudited.add("commands that run when it is loaded were not executed or interpreted");
  }
  const lines = content.replace(/^\uFEFF/, "").split(/\r?\n/);
  if (!/^---\s*$/.test(lines[0] as string)) return [...notAudited];
  const end = lines.findIndex((line, i) => i > 0 && /^(---|\.\.\.)\s*$/.test(line));
  const header = lines.slice(1, end < 0 ? undefined : end);
  let key: string | undefined;
  header.forEach((line, i) => {
    if (/^\s*(#|$)/.test(line)) return;
    // Belongs to the key above.
    if (key !== undefined && /^(\s|- |-$)/.test(line)) return;
    const m = /^(["']?)([A-Za-z][\w-]*)\1\s*:(?=\s|$)([^\n]*)$/s.exec(line);
    if (!m) {
      notAudited.add("frontmatter has a form that is not interpreted");
      return;
    }
    key = m[2] as string;
    const value = (m[3] as string).replace(/\s#.*$/s, "").trim();
    if (key === "hooks" || key === "mcpServers")
      notAudited.add(`${key} declared in frontmatter were not executed or interpreted`);
    else if (key === "permissionMode") {
      if (/^["']?bypassPermissions\b/.test(value))
        findings.push(
          finding(
            "AG003",
            rel,
            "permissionMode is bypassPermissions: every tool runs without approval",
            "permission-surface",
            { line: i + 2 },
          ),
        );
      else if (!/^["']?[A-Za-z]+["']?$/.test(value))
        notAudited.add("permissionMode in frontmatter has a form that is not interpreted");
    } else if (key === "allowed-tools" || key === "allowedTools") {
      // "Bash(git add:*), Read", "[Read, Bash]" or one "- Tool" per line.
      const items =
        value.length > MAX_VALUE_LENGTH
          ? []
          : [...value.replace(/^\[(.*)\]$/, "$1").matchAll(/[^\s,"'(]+(\([^)]*\))?/g)].map(
              (item) => item[0],
            );
      let next = i + 1;
      for (; /^\s*-\s/.test(header[next] ?? ""); next++)
        items.push(
          (header[next] as string).replace(/^\s*-\s+/, "").replace(/^(["'])(.*)\1\s*$/, "$2"),
        );
      if (items.length === 0 || /^[|>&*{!]/.test(value) || /^\s+\S/.test(header[next] ?? ""))
        notAudited.add(`${key} in frontmatter has a form that is not interpreted`);
      for (const item of items)
        if (item.length > MAX_VALUE_LENGTH)
          notAudited.add(`${key} in frontmatter has a form that is not interpreted`);
        else analyzePermissionString(item, rel, findings);
    }
  });
  return [...notAudited];
}
/** Cut values that are too long to match; returns whether there were any. */
function shortenValues(data: unknown): { data: unknown; cut: boolean } {
  let cut = false;
  const short = (text: string) => {
    if (text.length <= MAX_VALUE_LENGTH) return text;
    cut = true;
    return text.slice(0, MAX_VALUE_LENGTH);
  };
  const visit = (value: unknown): unknown => {
    if (typeof value === "string") return short(value);
    if (Array.isArray(value)) return value.map(visit);
    if (isRecord(value))
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [short(k), visit(v)]));
    return value;
  };
  return { data: visit(data), cut };
}

/**
 * Permission settings present in an otherwise supported file that this tool
 * does not interpret. The file must then not count as completely audited.
 */
function uninterpretedPermissions(data: unknown, rel: string): string | undefined {
  if (!isRecord(data)) return undefined;
  const has = (...keys: string[]) => keys.some((key) => data[key] !== undefined);
  if (/(^|\/)\.gemini\/settings\.json$/i.test(rel))
    // Only settings known not to change permissions keep the audit complete.
    return Object.keys(data).every((key) =>
      /^(\$schema|mcpServers|ui|theme|ide|privacy|telemetry|model|selectedAuthType)$/.test(key),
    )
      ? undefined
      : "Gemini CLI settings that can change permissions";
  if (/(^|\/)\.vscode\/settings\.json$/i.test(rel))
    return Object.keys(data).some((key) => /^chat\..*(autoApprove|autoReply|trust)/i.test(key))
      ? "VS Code chat approval settings"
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
        } else if (isNamedSecret(key, v)) {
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
    let line = 1;
    let from = 0;
    for (const m of content.matchAll(rule.pattern)) {
      for (; from < m.index; from++) if (content.charCodeAt(from) === 10) line++;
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
    const depth = file.rel.split("/").length;
    const above = file.abs.split(path.sep).slice(0, -depth).join(path.sep);
    const location = locationOf(above, file.rel);
    const isConfig = isConfigFile(location);
    const unsupportedKind = unsupportedConfigKind(location);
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
    // Text with a stray NUL is still text, for an agent and for this scan.
    if (!isConfig && !content.includes("\uFFFD")) content = content.replaceAll("\0", " ");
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
      } else if (isAgentMarkdown(location))
        skipped.push(skippedEntry(file.rel, "binary agent file; not audited"));
      continue; // generic binary files are out of scope
    }
    filesInspected++;
    for (const reason of analyzeFrontmatter(location, file.rel, content, findings))
      skipped.push(skippedEntry(file.rel, `${reason}; review them by hand`));
    if (isConfig) {
      configurationsFound++;
      try {
        const { data, cut } = shortenValues(parseJsonc(content));
        if (cut)
          skipped.push(
            skippedEntry(
              file.rel,
              `values longer than ${MAX_VALUE_LENGTH} characters were only analyzed in part`,
            ),
          );
        findings.push(...analyzeConfig(data, file.rel));
        for (const reason of analyzeHooks(data, file.rel, findings))
          skipped.push(skippedEntry(file.rel, reason));
        const uninterpreted = uninterpretedPermissions(data, location);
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
    target: display(target),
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
