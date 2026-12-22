# Architecture

`src/gitignore.ts`: `.gitignore` rules and glob matcher (root and nested
files; see `docs/GITIGNORE.md`).
`src/index.ts`: rule registry, configuration discovery, safe walker (ignores, limits, symlinks),
config extraction for the three MCP shapes, AG002–AG010 analyzers, Secretlint
integration for AG001, dedupe/severity filtering, terminal formatting.
`src/cli.ts`: thin Commander wrapper. Renaming only touches `TOOL_NAME`,
`package.json`, and doc titles.
