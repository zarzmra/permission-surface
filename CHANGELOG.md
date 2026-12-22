# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security

- Permissions in Claude Code's prefix form (`Bash(rm:*)`, `Bash(sudo:*)`,
  `Bash(bash:*)`, `Bash(curl:*)`, `Bash(:*)`) were reported as clean. They now
  raise the same findings as `Bash(rm *)`.
- `permissions.defaultMode: "bypassPermissions"` (AG003), broad
  `permissions.additionalDirectories` (AG004), `enableAllProjectMcpServers`
  (AG008) and Gemini CLI `trust: true` (AG005) are detected.
- Literal secrets are detected in server arguments (`--api-key VALUE`,
  `API_TOKEN=VALUE`, `--header "Authorization: Bearer VALUE"`) and in nested
  server keys such as `oauth.clientSecret` (AG002).
- Inline code is detected behind `env`, versioned interpreters
  (`python3.12`), Windows `.exe` names and a `command` that includes its
  arguments (AG003).
- Control characters and bidirectional overrides in names and paths are
  replaced with U+FFFD, so a scanned repository cannot clear the terminal or
  forge report lines.
- Hooks (Claude Code settings, plugin `hooks/hooks.json`, Cursor) and helper
  commands such as `apiKeyHelper` are analyzed as text, never executed. They
  were ignored and the audit was reported as complete. Now every hook that runs
  a command, a tool or a model makes it incomplete, and evident patterns
  (`curl … | sh`, self-approval, secrets, network access) raise findings
  (`docs/HOOKS.md`).
- A hostile `.gitignore` pattern with many `*` no longer hangs the scan.
- Gemini CLI and OpenCode permission settings, which are not interpreted, now
  make the analysis explicitly incomplete instead of clean.

- An escaped wildcard in `.gitignore` (`config\*`) hid other files from the
  audit, and the text of an invalid rule was printed. Rules are now matched by
  a glob matcher instead of a generated regular expression, which also
  removes the slow and aborted scans with many or long rules.
- Long values no longer make the scan take minutes.
- More grants are detected: `Bash(bash*)`, `Bash(env:*)`, `Bash(npx:*)`,
  `PowerShell`, `Edit(**/*)`, `Read(//etc/**)`, `allowed-tools` and
  `permissionMode` in the frontmatter of skills, commands and subagents, and
  VS Code's `chat.tools.autoApprove`.
- More literal secrets are detected: in a `command` or `args` string,
  `--env=NAME=value`, names such as `OPENAI_KEY`, `GITHUB_PAT` or
  `PGPASSWORD`, `Cookie` and `Proxy-Authorization` headers and URL parameters
  such as `exaApiKey`.
- Inline code is detected behind `env -S`, `sudo` and other wrappers, and in
  combined options (`bash -ce`, `python3 -Ic`, `node -p`, `cmd /k`).
- Scanning a configuration directory itself (`scan .codex`), or one of its
  files, recognizes it like scanning the project does.
- Gemini CLI settings other than a short list of harmless keys make the audit
  incomplete. Plugin manifests and `.mcp.json` files without `mcpServers` are
  analyzed.
- HTTP hooks make the audit incomplete too: Claude Code obeys the reply of the
  server like the output of a command.
- Frontmatter that is not made of plain `key: value` lines, `` !`command` `` in
  skills, plugin manifests with inline hooks, language servers, monitors and
  `headersHelper` can no longer end in a complete audit.
- Committed files are audited even if `.gitignore` ignores them.
- Interpreters with a known script (`Bash(python -m pytest:*)`), project paths
  such as `Edit(/lib/**)` and empty environment values are not reported.
- Literal secrets are detected in URLs without a user name, connection strings,
  `--user name:password` and after a `${VAR}` reference.
- A NUL byte no longer hides the rest of a text file from the secret scan.

### Fixed (second review)

- Locations and references (`tokenUrl`, `--password-store`, `op://...`,
  `%VAR%`) are not reported as secrets, and options after the script name
  (`python3 srv.py -c cfg.toml`) are not reported as inline code.

- `.cursor/rules/*.mdc` and other non-JSON files under `.cursor/` and
  `.vscode/` are no longer parsed as JSON configuration.
- JSON files with a byte order mark are parsed; UTF-16 text with a byte order
  mark is secret-scanned instead of being treated as binary.
- Remote servers declared with Gemini CLI's `httpUrl` are recognized.

### CI

- Each job now packs the package, installs the tarball into a clean project
  outside the repository and runs the installed CLI (`--version`, `--help`,
  invalid command/option exit codes, bin shim, ESM import) on Ubuntu, macOS
  and Windows.
- Actions pinned to full commit SHAs (`actions/checkout` v7.0.1,
  `pnpm/action-setup` v6.1.1, `actions/setup-node` v7.2.0), all on the
  Node.js 24 runtime; `persist-credentials: false`.
- Dependabot (npm and GitHub Actions, weekly, grouped minor/patch) and issue
  and pull request templates.

### Fixed

- A project whose agent configuration is in a format this tool does not
  interpret (Codex TOML, Windsurf `mcp_config.json`, Continue YAML, Gemini
  CLI, Aider, other `*mcp*.json|toml|yaml`) is no longer reported as
  "Analysis complete: yes" with exit 0: each such file is listed in `skipped`
  as `unsupported format`, `complete` is false and the exit code is 1.

### Added

- `ScanResult.unsupportedConfigurations` and `ScanResult.secretScan`;
  `--no-secrets` is reported in JSON (`secretScan: false`) and in the
  terminal (`Secret scan: DISABLED`).
- Supplemental AG001 rules for OpenAI `sk-proj-`/`sk-svcacct-`/`sk-admin-`
  keys and GitHub `gh[pousr]_` / `github_pat_` tokens that the Secretlint
  recommended preset does not report.
- Terminal output says when no agent configuration was recognized.

### Added

- Initial MVP implementation.
- Explicit incomplete-analysis reporting: not-audited entries with reasons in
  terminal and JSON (`complete`/`skipped`), forcing exit code 1.
- `.claude.json` recognition (including nested per-project servers) and JSONC
  parsing for VS Code/OpenCode configs.
- Coverage thresholds (lines 90, branches 85, functions 90) enforced by
  `pnpm coverage`, and a CI matrix (Ubuntu/macOS/Windows, Node 24,
  `permissions: contents: read`) running install, check, and coverage.

### Fixed

- `.gitignore` now follows Git semantics exactly: patterns without a slash
  match at any level, patterns with a slash are relative to the `.gitignore`
  directory, `dir/` matches directories and their descendants, `*`/`?`/`**`
  and character classes behave as in Git, negations re-include (with Git's
  parent-directory rule), and nested `.gitignore` files apply relative to
  their directory. A sensitive/configuration file hidden by `.gitignore`,
  including inside a gitignored directory, is listed as not audited with
  `complete: false`; an uninterpretable rule is not applied and also makes
  the analysis explicitly incomplete. See `docs/GITIGNORE.md`.
- `deno eval` inline-code execution is now detected (AG003).

- Installed bin invoked through its symlink now runs (was a silent no-op
  exiting 0); Commander usage errors exit 2.
- `permissions.deny`/`ask` entries are no longer reported as granted
  permissions; scoped `Read(/home/user/project/**)` is no longer "broad".
- AG002 now catches URL-embedded passwords, `${VAR:-literal}` fallbacks,
  literal Authorization headers, and `private_key` fields; AG003/AG004/AG007
  catch `sh -ec`, `python3 -c`, `Bash(rm *)`, `Read(**)`, and
  `allowedDomains: ["**"]`.
- `--severity` filters display only; summary and exit code reflect all findings.
- Generic secret-shaped values in names/paths/hosts/files are redacted from
  evidence in terminal and JSON output.
- `prepack` build and `publishConfig.access: public` for the scoped package.

### Changed

- Adopted the approved product name `permission-surface` (package `@zarzmra/permission-surface`)
  before first publication; diagnostic/rule codes and behavior are unchanged.
