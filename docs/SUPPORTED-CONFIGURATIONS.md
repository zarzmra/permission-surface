# Supported configurations

| Shape                            | Clients                                                                               |
| -------------------------------- | ------------------------------------------------------------------------------------- |
| `mcpServers`                     | Claude Code, Claude Desktop, Cursor, generic `.mcp.json` / `mcp.json`                 |
| `servers`                        | VS Code `.vscode/mcp.json`                                                            |
| `mcp` / `mcp.servers`            | OpenCode `opencode.json` (v1 and v2)                                                  |
| `permissions.allow` string lists | Claude Code style `settings.json` (`Bash(*)`, `Edit(*)`, `WebFetch(*)`, `Read(/...)`) |

Other JSON files are still secret-scanned, but permission semantics are only
inferred where the format explicitly expresses them.

Which files are in scope is decided by `.gitignore` with Git semantics
(root and nested files, negations included); see `docs/GITIGNORE.md`.
Sensitive/configuration files hidden by `.gitignore` are reported as not
audited instead of being silently skipped.

Permission strings are only treated as grants inside allow-style lists
(`allow`, `allowedTools`, `autoApprove`, `alwaysAllow`, `permissions.allow`,
`permissions` arrays). Entries under `deny`/`ask` or deny-style lists
(`disallowedTools`, `deniedTools`, ...) are never reported as granted.
