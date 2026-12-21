# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- Initial MVP implementation.
- Explicit incomplete-analysis reporting: not-audited entries with reasons in
  terminal and JSON (`complete`/`skipped`), forcing exit code 1.
- `.claude.json` recognition (including nested per-project servers) and JSONC
  parsing for VS Code/OpenCode configs.

### Fixed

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
