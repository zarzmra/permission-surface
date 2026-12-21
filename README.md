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

- Secret detection via `@secretlint/core` recommended preset, values always redacted.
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
  plus a documented subset of `.gitignore`; size and depth limits apply.
- Terminal/JSON output, `--severity` display filter, `--no-secrets`, `explain <id>`.
- Incomplete analysis is explicit, never a silent clean: oversized files,
  over-depth directories, gitignored sensitive/config files, symlinks, and
  unparseable configs are listed under "Not audited" (terminal and JSON
  `skipped`, with `complete: false`) and force exit code 1.
- Evidence redaction covers generic secret-shaped values hiding in server
  names, tool names, path segments, host labels, and file names.

## Installation

Requires Node.js 24+ and pnpm.

```sh
pnpm install
pnpm build
node dist/cli.js --help
```

Not yet published to npm.

## Quick start

```sh
node dist/cli.js scan .
node dist/cli.js scan . --format json
node dist/cli.js scan . --severity high
node dist/cli.js scan . --no-secrets
node dist/cli.js explain AG001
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
`docs/RULES.md`.

## Security

See `docs/SECURITY.md` and `docs/PRIVACY.md`. Sensitive files are reported by
name without reading their contents.

## Supported environments

Node.js 24+ on Linux (verified). macOS/Windows not yet verified on real machines.

## Limitations

- Not a certified security product; it cannot detect every vulnerability.
- `.gitignore` support is a subset (no negations, no nested ignore files).
- JSONC is parsed by stripping comments/trailing commas; a config that still
  cannot be parsed raises AG010 and is listed as not audited (exit 1).
- Ordinary gitignored files and ignored directories (`node_modules`, `dist`,
  ...) are out of scope by design; gitignored sensitive/config files are
  listed as not audited instead of silently skipped.
- Evidence redaction of generic values is heuristic (secret-shaped tokens);
  a short or plain-word secret in a name could still be shown. Known
  credential shapes are always redacted and secret values are never printed
  as evidence.
- Gitleaks is not bundled; git-history scanning is out of scope.

## Development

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
