# Supported configurations

| Shape                            | Clients                                                                               |
| -------------------------------- | ------------------------------------------------------------------------------------- |
| `mcpServers`                     | Claude Code, Claude Desktop, Cursor, generic `.mcp.json` / `mcp.json`                 |
| `servers`                        | VS Code `.vscode/mcp.json`                                                            |
| `mcp` / `mcp.servers`            | OpenCode `opencode.json` (v1 and v2)                                                  |
| `permissions.allow` string lists | Claude Code style `settings.json` (`Bash(*)`, `Edit(*)`, `WebFetch(*)`, `Read(/...)`) |

Other JSON files are still secret-scanned, but permission semantics are only
inferred where the format explicitly expresses them.

## Recognized but not audited

These agent/MCP configuration locations are recognized but their permission
semantics are **not** interpreted. Each one is listed under "Not audited"
(`skipped`, reason `unsupported format (<kind>)`), counted in
`unsupportedConfigurations`, and makes the result `complete: false` with exit
code 1, so a project configured only through them can never be reported as a
clean, complete audit. Their content is still secret-scanned.

| Location                                                                                                                                                   | Kind          |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- |
| `.codex/**/*.toml` (for example `.codex/config.toml`)                                                                                                      | Codex (TOML)  |
| `.windsurf/**`, `.codeium/**` (for example `mcp_config.json`)                                                                                              | Windsurf      |
| `.continue/**/*.yaml`, `*.yml`, `*.json`                                                                                                                   | Continue      |
| `.gemini/**` structured files other than `.gemini/settings.json`                                                                                           | Gemini CLI    |
| `.aider.conf.yml` / `.aider.conf.yaml`                                                                                                                     | Aider         |
| any other `*.json`, `*.jsonc`, `*.toml`, `*.yaml`, `*.yml` whose name contains `mcp` as a word (`mcp.yaml`, `mcp-servers.toml`, `cline_mcp_settings.json`) | MCP (generic) |

`.gemini/settings.json` is read with the `mcpServers` shape, including
`httpUrl` and `trust`. When it also has `tools`, `coreTools`, `allowedTools`,
`autoAccept` or `security`, and when `opencode.json` has `permission` or
`tools` (top level or per agent), those settings are not interpreted: the file
is listed as not audited and the exit code is 1.

Claude Code settings read besides `permissions.allow`:
`permissions.defaultMode`, `permissions.additionalDirectories` and
`enableAllProjectMcpServers`. Current Claude Code versions (2.1.257 and later)
ignore `bypassPermissions` in project files; it is reported anyway because
older versions, user settings and managed settings honor it.

`hooks` and helper commands get a static text analysis and, except for HTTP
hooks, are always listed as not audited: see [HOOKS.md](HOOKS.md).

Which files are in scope is decided by `.gitignore` with Git semantics
(root and nested files, negations included); see `docs/GITIGNORE.md`.
Sensitive/configuration files hidden by `.gitignore` are reported as not
audited instead of being silently skipped.

Permission strings are only treated as grants inside allow-style lists
(`allow`, `allowedTools`, `autoApprove`, `alwaysAllow`, `permissions.allow`,
`permissions` arrays). Entries under `deny`/`ask` or deny-style lists
(`disallowedTools`, `deniedTools`, ...) are never reported as granted.
