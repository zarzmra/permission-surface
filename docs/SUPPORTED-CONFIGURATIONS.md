# Supported configurations

| Shape                            | Clients                                                                                                                                            |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mcpServers`                     | Claude Code (also `.claude-plugin/plugin.json`), Claude Desktop, Cursor, generic `.mcp.json` / `mcp.json` (with or without the `mcpServers` level) |
| `servers`                        | VS Code `.vscode/mcp.json`                                                                                                                         |
| `mcp` / `mcp.servers`            | OpenCode `opencode.json` (v1 and v2)                                                                                                               |
| `permissions.allow` string lists | Claude Code style `settings.json` (`Bash(*)`, `Edit(*)`, `WebFetch(*)`, `Read(/...)`)                                                              |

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
`httpUrl` and `trust`. Any other key except `$schema`, `ui`, `theme`, `ide`,
`privacy`, `telemetry`, `model` and `selectedAuthType` is not interpreted. The
same applies to `permission` and `tools` in `opencode.json` (top level or per
agent) and to VS Code's `chat.*.autoApprove` settings. The file is then listed
as not audited and the exit code is 1.

In the YAML frontmatter of Claude Code skills, commands and subagents, only
lines of the form `key: value` are read, and of those only `allowed-tools`
(simple lists) and `permissionMode` are interpreted. `hooks`, `mcpServers` and
any other form of YAML at the first level are listed as not audited.

Values longer than 10,000 characters are analyzed in part and reported as such.
`node_modules`, `.git`, `dist`, `build`, `coverage`, `.next` and `.turbo` are not
scanned or listed, except inside `.claude`, `.cursor` and `.gemini`, where only
the first two are skipped.

Not recognized: permissions granted outside the scanned tree (user or managed
settings, command line flags) and formats not named on this page. A clean
result says nothing about them.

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
