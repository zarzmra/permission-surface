/**
 * .gitignore support with Git's semantics (gitignore(5)) for the
 * working-tree `.gitignore` files in the scanned root and its subdirectories.
 * The rules are described in docs/GITIGNORE.md.
 *
 * Patterns are matched by a small glob matcher, not by a regular expression
 * built from the file: the scanned repository is untrusted, and its text must
 * neither become regular expression syntax nor cause exponential
 * backtracking. Like Git, it compares bytes: `?` does not match "é", which
 * takes two bytes in UTF-8.
 *
 * A rule that cannot be interpreted reliably is NOT applied and is reported
 * in `unsupported`; the walker turns that into an explicit
 * incomplete-analysis entry instead of a silent clean.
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

/** Comparisons left; shared by all the files of a scan. */
export interface WorkBudget {
  left: number;
}

/** A byte, a set of bytes (`?` and `[...]`), or `*`. */
type Token = number | Uint8Array | "*";
/** Tokens of one path segment, or `**` as a whole segment. */
type Segment = Token[] | "**";

interface GitignoreRule {
  negated: boolean;
  dirOnly: boolean;
  /** Undefined for a pattern without a slash: it matches the basename. */
  path: Segment[] | undefined;
  name: Token[];
}

/**
 * ASCII only: the strings below hold bytes, not characters.
 */
const toLowerCase = (bytes: string): string =>
  bytes.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32));
/** One character per UTF-8 byte. */
const toBytes = (text: string): string => Buffer.from(text, "utf8").toString("latin1");

const POSIX_CLASSES: Record<string, RegExp> = {
  alnum: /[A-Za-z0-9]/,
  alpha: /[A-Za-z]/,
  blank: /[ \t]/,
  // eslint-disable-next-line no-control-regex -- that is what [:cntrl:] means
  cntrl: /[\x00-\x1f\x7f]/,
  digit: /[0-9]/,
  graph: /[!-~]/,
  lower: /[a-z]/,
  print: /[ -~]/,
  punct: /[!-/:-@[-`{-~]/,
  space: /[ \t-\r]/,
  upper: /[A-Z]/,
  xdigit: /[A-Fa-f0-9]/,
};
const ANY_BYTE = new Uint8Array(256).fill(1);

/** Compile one `[...]` class starting at `start`; returns the set + next index. */
function compileClass(pattern: string, start: number): { set: Uint8Array; next: number } {
  let i = start + 1;
  const negated = pattern[i] === "!" || pattern[i] === "^";
  if (negated) i++;
  const set = new Uint8Array(256);
  const readByte = (): number => {
    if (pattern[i] === "\\") i++;
    if (i >= pattern.length) throw new Error("unterminated character class");
    return pattern.charCodeAt(i++);
  };
  for (let first = true; ; first = false) {
    const ch = pattern[i];
    if (ch === undefined) throw new Error("unterminated character class");
    if (ch === "/") throw new Error("slash inside character class");
    if (ch === "]" && !first) {
      i++;
      break;
    }
    if (ch === "[" && pattern[i + 1] === ":") {
      const end = pattern.indexOf(":]", i + 2);
      if (end === -1) throw new Error("unterminated POSIX character class");
      const name = pattern.slice(i + 2, end);
      if (name.startsWith("^")) throw new Error("negated POSIX character class");
      const members = Object.hasOwn(POSIX_CLASSES, name) ? POSIX_CLASSES[name] : undefined;
      if (!members) throw new Error("unknown POSIX character class");
      for (let b = 0; b < 256; b++) if (members.test(String.fromCharCode(b))) set[b] = 1;
      i = end + 2;
      continue;
    }
    const from = readByte();
    let to = from;
    if (pattern[i] === "-" && pattern[i + 1] !== undefined && pattern[i + 1] !== "]") {
      i++;
      to = readByte();
      if (to < from) throw new Error("invalid character class or range");
    }
    set.fill(1, from, to + 1);
  }
  return { set: negated ? set.map((v) => 1 - v) : set, next: i };
}

/** Compile one path segment (no `/`). */
function compileSegment(segment: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < segment.length) {
    const ch = segment[i] as string;
    if (ch === "*") {
      while (segment[i] === "*") i++;
      tokens.push("*");
    } else if (ch === "?") {
      tokens.push(ANY_BYTE);
      i++;
    } else if (ch === "[") {
      const compiled = compileClass(segment, i);
      tokens.push(compiled.set);
      i = compiled.next;
    } else {
      if (ch === "\\") i++;
      if (i >= segment.length) throw new Error("trailing backslash");
      tokens.push(segment.charCodeAt(i++));
    }
  }
  return tokens;
}

/**
 * Match a sequence with wildcards against a sequence of items. After a star
 * the shortest match is always good enough, so only the last star seen is
 * retried: the time is at most pattern length x item count.
 */
function matchSequence<P>(
  pattern: P[],
  length: number,
  budget: WorkBudget,
  isStar: (p: P) => boolean,
  matches: (p: P, index: number) => boolean,
): boolean {
  let p = 0;
  let i = 0;
  let star = -1;
  let retry = 0;
  while (i < length) {
    budget.left--;
    if (p < pattern.length && isStar(pattern[p] as P)) {
      star = p++;
      retry = i;
    } else if (p < pattern.length && matches(pattern[p] as P, i)) {
      p++;
      i++;
    } else if (star >= 0) {
      p = star + 1;
      i = ++retry;
    } else return false;
  }
  while (p < pattern.length && isStar(pattern[p] as P)) p++;
  return p === pattern.length;
}
const matchByte = (token: Token, byte: number): boolean =>
  typeof token === "number" ? token === byte : (token as Uint8Array)[byte] === 1;
function matchName(tokens: Token[], name: string, budget: WorkBudget): boolean {
  budget.left--;
  // Most rules fail here: the end of the pattern is not the end of the name.
  const last = tokens.at(-1) as Token;
  if (last !== "*" && !matchByte(last, name.charCodeAt(name.length - 1))) return false;
  return matchSequence(
    tokens,
    name.length,
    budget,
    (t) => t === "*",
    (t, i) => matchByte(t, name.charCodeAt(i)),
  );
}
const matchPath = (segments: Segment[], parts: string[], budget: WorkBudget): boolean =>
  matchSequence(
    segments,
    parts.length,
    budget,
    (s) => s === "**",
    (s, i) => matchName(s as Token[], parts[i] as string, budget),
  );

function compileRule(rawPattern: string): GitignoreRule {
  if (rawPattern.includes("\0")) throw new Error("NUL byte in pattern");
  if (rawPattern.includes("\\/")) throw new Error("escaped slash in pattern");
  let pattern = rawPattern;
  const negated = pattern.startsWith("!");
  if (negated) {
    pattern = pattern.slice(1);
    if (pattern === "") throw new Error("negation without a pattern");
    // Git ignores case on macOS and Windows (core.ignorecase). Only here could
    // telling "A" from "a" hide a file that Git sees; elsewhere it audits more.
    pattern = toLowerCase(pattern).replaceAll("[:upper:]", "[:lower:]");
  }
  const dirOnly = pattern.endsWith("/");
  if (dirOnly) pattern = pattern.slice(0, -1);
  const anchored = pattern.includes("/");
  if (pattern.startsWith("/")) pattern = pattern.slice(1);
  if (pattern === "") throw new Error("empty pattern");
  if (!anchored) return { negated, dirOnly, path: undefined, name: compileSegment(pattern) };
  const segments = pattern.split("/").map((segment): Segment => {
    if (segment === "") throw new Error("empty path segment");
    if (segment === "." || segment === "..") throw new Error("dot path segment");
    if (segment === "**") return "**";
    // Git versions differ on "b**/x": some let it cross directories.
    if (segment.includes("**")) throw new Error("double-star next to other characters");
    return compileSegment(segment);
  });
  // A trailing "/**" matches what is inside the directory, not the directory.
  if (segments.length > 1 && segments.at(-1) === "**") segments.push(["*"]);
  return { negated, dirOnly, path: segments, name: [] };
}

/** Strip trailing spaces that are not backslash-escaped (Git rule). */
function stripTrailingSpaces(line: string): string {
  let end = line.length;
  while (end > 0 && line[end - 1] === " ") end--;
  let backslashes = 0;
  while (backslashes < end && line[end - 1 - backslashes] === "\\") backslashes++;
  // An escaped space is literal: keep it.
  return line.slice(0, backslashes % 2 === 1 && end < line.length ? end + 1 : end);
}

/**
 * With a `budget`, no rule applies once it is used up: more files are audited,
 * never fewer, and the caller reports it.
 */
export function compileGitignore(
  text: string,
  budget: WorkBudget = { left: Infinity },
): CompiledGitignore {
  const rules: GitignoreRule[] = [];
  const unsupported: GitignoreUnsupportedRule[] = [];
  toBytes(text.replace(/^\uFEFF/, ""))
    .split("\n")
    .forEach((rawLine, index) => {
      if (rawLine.startsWith("#")) return;
      const line = stripTrailingSpaces(rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine);
      if (line === "") return;
      try {
        rules.push(compileRule(line));
      } catch (err) {
        // Every message above is a fixed text: the rule itself is not shown.
        unsupported.push({ line: index + 1, reason: (err as Error).message });
      }
    });
  const decide = (parts: string[], isDir: boolean): boolean | undefined => {
    const name = parts.at(-1) as string;
    const folded = parts.map(toLowerCase);
    const foldedName = toLowerCase(name);
    // The last matching pattern decides, so look from the end.
    for (let i = rules.length - 1; i >= 0; i--) {
      const rule = rules[i] as GitignoreRule;
      if (budget.left <= 0) return undefined;
      if (rule.dirOnly && !isDir) continue;
      const matched = rule.path
        ? matchPath(rule.path, rule.negated ? folded : parts, budget)
        : matchName(rule.name, rule.negated ? foldedName : name, budget);
      if (budget.left <= 0) return undefined;
      if (matched) return !rule.negated;
    }
    return undefined;
  };
  const partsOf = (rel: string): string[] =>
    toBytes(rel.replace(/^\.\//, "").replace(/\/$/, ""))
      .split("/")
      .filter((part) => part !== "");
  const decision = (rel: string, isDir: boolean): boolean | undefined => {
    const parts = partsOf(rel);
    return parts.length === 0 ? undefined : decide(parts, isDir);
  };
  const isIgnored = (rel: string, isDir: boolean): boolean => {
    const parts = partsOf(rel);
    // Git: a file cannot be re-included if a parent directory is excluded.
    for (let i = 1; i < parts.length; i++)
      if (decide(parts.slice(0, i), true) === true) return true;
    return parts.length > 0 && decide(parts, isDir) === true;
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
