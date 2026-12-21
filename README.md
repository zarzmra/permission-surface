# AgentGuard (provisional name)

Audit AI agent configurations, MCP permissions, and exposed secrets locally.

> Provisional internal name: the final product name is pending an owner decision
> because existing projects use similar names.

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
- Parses `mcpServers`, VS Code `servers`, and OpenCode `mcp` configuration shapes.
- Flags literal secret env values while accepting `${VAR}` / `{env:VAR}` references.
- Flags shell execution grants, broad paths (`/`, `~`, `$HOME`), pre-approved
  delete-style tools, wildcard network, escaping symlinks/paths, `.env`/key references.
- Remote servers reported by origin only; plain `http` is high severity.
- Read-only: never modifies files, never executes configured commands, never
  connects to servers, no telemetry, nothing transmitted.
- Ignores `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`, `.turbo`,
  plus a documented subset of `.gitignore`; size and depth limits apply.
- Terminal/JSON output, `--severity` filter, `--no-secrets`, `explain <id>`.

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

Exit codes: `0` no high/critical findings, `1` high or critical findings,
`2` invalid CLI usage or missing target.

## Examples

`examples/safe-project/` scans clean. `examples/intentionally-insecure-project/`
contains fictional risky configuration for demonstration.

## Output

```text
AgentGuard (provisional name)
Target
  Path: .
  Files inspected: 3
  Configurations found: 1
Security findings
HIGH  AG003  Dangerous command execution
  File: .mcp.json
  Server: shell
  Evidence: server "shell" runs through a shell
  Source: agentguard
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
- JSONC configs are reported as unparseable (AG010), not silently reinterpreted.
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
