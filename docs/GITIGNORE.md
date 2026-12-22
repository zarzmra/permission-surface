# .gitignore semantics

permission-surface reads the working-tree `.gitignore` files in the scanned
root and in its subdirectories, with Git's semantics (gitignore(5)):

- Blank lines match nothing. A line starting with `#` is a comment; `\#` is a
  literal `#`. Trailing spaces are stripped unless escaped with a backslash;
  leading spaces are literal. CRLF line endings are accepted.
- A leading `!` negates the pattern (`\!` is a literal `!`). The last matching
  pattern decides.
- A trailing `/` matches directories only, and therefore everything under a
  matched directory.
- A pattern with no slash (other than the trailing directory slash) matches
  the basename at any level below the `.gitignore` directory. For example
  `config` matches `config`, `a/config`, and everything under either.
- A pattern with a slash at the beginning or in the middle is relative to the
  directory containing the `.gitignore` file. For example `/config` matches
  only the root `config`, and `doc/frotz` does not match `a/doc/frotz`.
- `*` matches anything except `/`, `?` matches one character except `/`, and
  `[...]` is a character class (ranges, `[!...]`/`[^...]` negation, POSIX
  classes such as `[[:alpha:]]`) that never matches `/`. Like Git, names are
  compared byte by byte: `?` does not match `é`, which takes two bytes.
- A double-star as a whole path segment crosses directories: leading, it
  matches in all directories; trailing, it matches everything inside the
  preceding directory but not that directory itself; in the middle, it
  matches zero or more directories. In a pattern without a slash,
  consecutive asterisks are ordinary single-star wildcards, as in Git.
- A backslash escapes the next character literally.
- Re-inclusion follows Git's rule: a file cannot be re-included if a parent
  directory of that file is excluded. `config/*` plus `!config/keep.json`
  re-includes the file; `config/` plus `!config/keep.json` does not.
- Patterns in a subdirectory `.gitignore` apply relative to that subdirectory
  and override patterns from shallower files. Inside an excluded directory no
  nested `.gitignore` is read, matching Git.
- Rules that ignore are case-sensitive on every system; negations are not.
  Git ignores case for both on macOS and Windows (`core.ignorecase`), so this
  can only audit more files than Git shows, never fewer.
- The global gitignore and `.git/info/exclude` are not read. Not applying
  them only ever audits more, never less.

## Safety rules on top of Git semantics

Git invisibility is not agent invisibility: an agent can still read a
gitignored file. Therefore:

- A sensitive file (`.env*` except `.env.example`, private keys, credentials)
  or a recognized configuration file that is gitignored — directly, or inside
  a gitignored directory at any depth — is listed under "Not audited"
  (`skipped`, with `complete: false`) and forces exit code 1. It never
  silently disappears from the audit.
- Ordinary gitignored files, and ordinary files under gitignored
  directories, are out of scope by design and do not affect completeness.
- Symlinks are reported as not audited wherever they appear, including
  inside gitignored directories; escaping symlinks also raise AG008.
- A rule that cannot be interpreted reliably is not applied and makes the
  analysis explicitly incomplete, with the `.gitignore` path and line number
  listed under "Not audited" (the raw rule text is never printed). This
  covers unterminated or invalid character classes, unknown or negated POSIX
  classes, a slash inside a character class, a trailing backslash, an
  escaped slash, an empty pattern or negation, an empty/`.`/`..` path
  segment, a NUL byte, and `**` next to other characters in a pattern with a
  slash (`b**/x`), which Git versions treat differently. The files such a rule might have hidden are still
  audited normally.
- A file that is committed or staged is audited even if a rule ignores it, as
  Git does. The list comes from `.git/index`, read directly: Git is never run,
  because the configuration of an untrusted repository can execute commands.
  This works when the scan starts at the top of a repository with SHA-1 objects
  and an ordinary index. In a linked worktree, a submodule or a subdirectory,
  tracked files that a rule ignores are not seen.
- Matching has a fixed budget for the whole scan. If the rules use it up, no
  more files are ignored and the analysis is reported as incomplete.
- An unreadable `.gitignore`, one larger than 256 KiB, or one that is not a regular file, is likewise
  listed as not audited and its rules are not applied. A symlinked
  `.gitignore` is not read; the symlink itself is reported as not audited.
