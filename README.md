# permission-surface

Audit AI agent configurations, MCP permissions, and exposed secrets locally.

## Problem

Agents and MCP servers get filesystem, shell, network, and credential access
through JSON config files. It is easy to grant far more than intended, or to
paste a real token into a committed file.

## Solution

A read-only local scanner that combines the Secretlint engine (credential
detection) with agent-configuration semantics: shell grants, filesystem scope,
remote servers, destructive pre-approvals, and sensitive-file references —
reported as stable rules AG001–AG010 with remediation.

## Features

- Secret detection via the `@secretlint/core` recommended preset, plus
  supplemental rules for key formats the preset does not report (OpenAI
  `sk-proj-`/`sk-svcacct-`/`sk-admin-`, GitHub `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`
  and `github_pat_`); values are redacted.
- Parses `mcpServers`, VS Code `servers`, and OpenCode `mcp` configuration shapes,
  including `.claude.json` (with nested per-project `mcpServers`) and JSONC
  (comments/trailing commas, e.g. `.vscode/mcp.json`).
- Flags literal secrets while accepting clean `${VAR}` / `{env:VAR}` references:
  secret-named env/header values, URLs with embedded passwords,
  `${VAR:-literal}` fallbacks, literal `Authorization` headers, `private_key` fields.
- Flags shell/inline-code execution grants (including `sh -ec`, `python3 -c`),
  broad paths (`Read(**)`, `Read(/)`; scoped `Read(/home/user/project/**)` is fine),
  pre-approved delete-style tools/commands (`Bash(rm *)`), wildcard network
  (`allowedDomains: ["**"]`), escaping symlinks/paths, `.env`/key references.
- Permission context matters: `permissions.deny`/`ask` and deny-style lists are
  never reported as granted permissions; only allow-style lists are.
- Remote servers reported by origin only; plain `http` is high severity.
- Read-only: never modifies files, never executes configured commands, never
  connects to servers, no telemetry, nothing transmitted.
- Ignores `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`, `.turbo`,
  plus `.gitignore` with faithful Git semantics (root and nested files;
  see `docs/GITIGNORE.md`); size and depth limits apply.
- Terminal/JSON output, `--severity` display filter, `--no-secrets`, `explain <id>`.
- Incomplete analysis is explicit, never a silent clean: oversized files,
  over-depth directories, gitignored sensitive/config files (including
  inside gitignored directories), uninterpretable `.gitignore` rules,
  symlinks, unparseable configs and **agent configurations in formats it
  does not interpret** (Codex `.codex/*.toml`, Windsurf `mcp_config.json`,
  Continue `.continue/*.yaml`, Gemini CLI files other than
  `.gemini/settings.json`, Aider, and other `*mcp*.json|toml|yaml` files) are
  listed under "Not audited" (terminal and JSON `skipped`, reason
  `unsupported format`, with `complete: false`) and force exit code 1.
- A disabled secret scan is never hidden: `--no-secrets` sets
  `secretScan: false` in JSON and prints `Secret scan: DISABLED` in the
  terminal.
- Evidence redaction covers generic secret-shaped values hiding in server
  names, tool names, path segments, host labels, and file names.

## Installation

Requires Node.js 24+.

The npm package is not published yet. After its first public release, install the CLI globally:

```sh
npm install --global @zarzmra/permission-surface
permission-surface --help
```

Or run it once without installing:

```sh
npx @zarzmra/permission-surface scan .
```

## Quick start

```sh
permission-surface scan .
permission-surface scan . --format json
permission-surface scan . --severity high
permission-surface scan . --no-secrets   # reported as "Secret scan: DISABLED"
permission-surface explain AG001
```

## Usage

Exit codes: `0` complete analysis with no high/critical findings, `1` high or
critical findings **or incomplete analysis** (anything listed as not audited),
`2` invalid CLI usage or missing target.

`--severity <level>` only filters which findings are displayed (at or above
the level). The summary always counts all findings and the exit code always
reflects all findings, so `--severity critical` cannot turn existing high
findings into a clean exit 0.

Symlinks inside the scanned tree are not followed and are listed as not
audited (escaping ones also raise AG008 and are never read). An explicitly
named symlink-to-directory target is resolved and audited; a
symlink-to-external-file target raises AG008 and its content is not read.

## Examples

`examples/safe-project/` scans clean. `examples/intentionally-insecure-project/`
contains fictional risky configuration for demonstration.

## Output

`--format json` prints one document: `tool`, `version`, `target`,
`filesInspected`, `configurationsFound`, `unsupportedConfigurations`,
`secretScan`, `complete`, `skipped[]` (`file`, `reason`), `summary` (counts per
severity, before the display filter), `severityFilter` (only with
`--severity`) and `findings[]` (`id`, `severity`, `title`, `file`, `evidence`,
`source`, `remediation`, and `line`/`server` when known).

```text
permission-surface
Target
  Path: .
  Files inspected: 3
  Configurations found: 1
  Analysis complete: yes
Security findings
HIGH  AG003  Dangerous command execution
  File: .mcp.json
  Server: shell
  Evidence: server "shell" runs through a shell
  Source: permission-surface
Summary
  Critical: 0
  High: 1
  Medium: 0
  Low: 0
```

## Configuration

No configuration file of its own; it audits yours. Rules are documented in
`docs/RULES.md`; `.gitignore` semantics in `docs/GITIGNORE.md`.

## Security

See `docs/SECURITY.md` and `docs/PRIVACY.md`. Sensitive files are reported by
name without reading their contents.

## Supported environments

Node.js 24+. The release CI gate verifies Ubuntu and Windows. Each job runs the
frozen-lockfile install, full check, and coverage suite, then packs the package
with `npm pack`, installs the tarball into a clean project outside the
repository (with the repository's `dist/` moved away), and runs the installed
CLI through `npx` and its bin shim (`--version`, `--help`, invalid command and
option exit codes). macOS is not included in the current release gate and has
not been validated for this release; compatibility should not be inferred.
On Windows, creating file symlinks may require a privilege the test process
does not have, so only those privilege-dependent file-symlink tests are
skipped with an explicit reason. Directory-symlink coverage runs through a
junction, and CLI exit-code checks invoke `node dist/cli.js`, the JavaScript
entry point launched by the npm `.cmd` shim.
## Limitations

- Not a certified security product; it cannot detect every vulnerability.
- `.gitignore`: root and nested working-tree files with Git semantics
  (negations included, with Git's parent-directory re-inclusion rule); the
  global gitignore and `.git/info/exclude` are not read. A rule that cannot
  be interpreted reliably is not applied and makes the analysis explicitly
  incomplete. Exact semantics: `docs/GITIGNORE.md`.
- JSONC is parsed by stripping comments/trailing commas; a config that still
  cannot be parsed raises AG010 and is listed as not audited (exit 1).
- Ordinary gitignored files and ignored directories (`node_modules`, `dist`,
  ...) are out of scope by design; gitignored sensitive/config files are
  listed as not audited instead of silently skipped.
- Evidence redaction of generic values is heuristic (secret-shaped tokens);
  a short or plain-word secret in a name could still be shown. Known
  credential shapes are redacted and secret values are never printed
  as evidence.
- Hooks and helper commands (`apiKeyHelper`, `statusLine`, ...) are read as
  text, never executed. Any hook that runs a command, a tool or a model keeps
  the analysis incomplete (exit 1); see `docs/HOOKS.md`.
- UTF-16 files are read only when they start with a byte order mark; without
  one they look binary and are out of scope.
- Medium findings do not fail the run: a project whose only problem is, for
  example, `Bash(rm:*)` (AG005) exits 0. Read the summary, not only the exit code.
- Gitleaks is not bundled; git-history scanning is out of scope.
- Secret detection covers what the Secretlint recommended preset reports
  plus the supplemental OpenAI/GitHub rules above. The preset validates some
  token checksums, so a fictional or malformed token may only be caught by
  the supplemental rules (or, inside a supported configuration, by AG002).
  Other providers' new key formats may not be detected; a clean secret scan
  is not proof that no credential is present.
- Agent configurations in unsupported formats are listed as not audited;
  their permissions are not interpreted, but their content is still
  secret-scanned.

## Development

To run from a source checkout:

```sh
pnpm install --frozen-lockfile
pnpm build
node dist/cli.js --help
```

Checks:

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm coverage
```

## Testing

Vitest suite using only fictional credentials in temporary directories,
including a read-only guarantee test.

## Contributing

See `CONTRIBUTING.md`.

## License

MIT, Copyright (c) 2026 zarzmra.

## Other zarzmra developer tools

- [mcp-wiring](https://github.com/zarzmra/mcp-wiring) — diagnose, validate and troubleshoot Model Context Protocol server configurations.
- [touched-tests](https://github.com/zarzmra/touched-tests) — run the tests affected by your Git changes.
