# Supported configurations

| Shape                            | Clients                                                                               |
| -------------------------------- | ------------------------------------------------------------------------------------- |
| `mcpServers`                     | Claude Code, Claude Desktop, Cursor, generic `.mcp.json` / `mcp.json`                 |
| `servers`                        | VS Code `.vscode/mcp.json`                                                            |
| `mcp` / `mcp.servers`            | OpenCode `opencode.json` (v1 and v2)                                                  |
| `permissions.allow` string lists | Claude Code style `settings.json` (`Bash(*)`, `Edit(*)`, `WebFetch(*)`, `Read(/...)`) |

Other JSON files are still secret-scanned, but permission semantics are only
inferred where the format explicitly expresses them.
