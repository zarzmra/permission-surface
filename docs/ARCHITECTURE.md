# Architecture

`src/index.ts`: rule registry, Git-faithful `.gitignore` compiler
(`compileGitignore`, root and nested files; see `docs/GITIGNORE.md`), safe
walker (ignores, limits, symlinks),
config extraction for the three MCP shapes, AG002–AG010 analyzers, Secretlint
integration for AG001, dedupe/severity filtering, terminal formatting.
`src/cli.ts`: thin Commander wrapper. Renaming only touches `TOOL_NAME`,
`package.json`, and doc titles.
