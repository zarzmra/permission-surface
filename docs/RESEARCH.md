# Research — permission-surface

Verified 2026-12-21. The product name `permission-surface` was approved
by the owner on 2026-12-21 after checking GitHub, npm, and general search;
several existing security/agent-control projects collided with the original
working title.

## Existing tools

| Tool                     | Official URL                                                                                                  | What it does                                                                                                                        | Verified limitation / gap we address                                                                                                                                                                                                                                  |
| ------------------------ | ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Secretlint               | https://github.com/secretlint/secretlint                                                                      | Pluggable secret detection in files (npm package `@secretlint/core`, built-in recommended preset rules for AWS/GitHub/OpenAI/etc.). | It finds credential-shaped strings. It does not understand agent/MCP configuration semantics: shell permissions, filesystem scope, remote servers, pre-approved destructive tools, or env-reference vs literal values.                                                |
| Gitleaks                 | https://github.com/gitleaks/gitleaks                                                                          | Go binary that scans git history/files for secrets with its own rule set.                                                           | External binary, not an embeddable JS library; scanning history is out of scope here. We do not download or install it. Secretlint (embeddable, MIT) covers the secret layer; a future optional Gitleaks adapter can shell out only if the user already installed it. |
| OWASP                    | https://owasp.org/                                                                                            | Security guidance (least privilege, secrets management).                                                                            | Guidance, not a tool. Our rules encode least-privilege checks for agent configs.                                                                                                                                                                                      |
| MCP / client config docs | https://modelcontextprotocol.io/ , https://code.claude.com/docs/en/mcp , https://opencode.ai/docs/mcp-servers | `mcpServers` / `servers` / OpenCode `mcp` shapes, permission allowlists such as `Bash(...)`.                                        | Vendors document how to grant access, not how to audit the aggregate exposure.                                                                                                                                                                                        |

## What we reuse

- `@secretlint/core` 15.1.0 (MIT, Node >=22.18) with its built-in
  `presetRecommend` rules, `maskSecrets: true`. We do not write our own
  secret regex engine.
- `commander` 15.1.0 (MIT).

## What we implement ourselves (the added value)

- Agent/MCP configuration semantics: AG002–AG010 analyze parsed config
  (shell execution grants, broad filesystem paths, destructive pre-approvals,
  remote origins, wildcard network, escaping symlinks/paths, sensitive-file
  references, missing remote auth) across Claude/Cursor/VS Code/OpenCode shapes.
- Safe local scanning: read-only, ignored directories, Git-faithful
  `.gitignore` support (root and nested), size/depth limits,
  symlink-escape refusal, sensitive files
  (`.env`, keys) reported by name without reading contents.
- One report: stable rule ids AG001–AG010, severity filtering, dedupe,
  provenance (`source: secretlint` vs `permission-surface`), terminal + JSON, exit codes.

## Where this product must NOT compete

- Not a secret-scanning engine: Secretlint/Gitleaks own credential patterns
  and git-history scanning.
- Not a SIEM, not an agent runtime, not a fixer: it never modifies files,
  executes configured commands, or connects to MCP servers.
- Not a certified security product; absence of findings is not proof of safety.

## Dependencies selected / discarded

Selected (npm-verified 2026-12-21): `@secretlint/core@15.1.0`,
`commander@15.1.0`; dev: `typescript@6.0.3` (7.1.2 rejected: typescript-eslint
peer range <6.1.0), `vitest@5.1.2`, `@vitest/coverage-v8@5.1.2`,
`eslint@10.17.0`, `@eslint/js@10.0.1`, `typescript-eslint@8.76.0`,
`prettier@3.10.3`, `@types/node@26.6.12`.
Discarded: Gitleaks as a bundled dependency (Go binary; auto-downloading
binaries would violate the no-surprise-install rule), custom secret regexes
(duplicates Secretlint), `ignore` npm package (Git-faithful gitignore semantics
are implemented and documented in `docs/GITIGNORE.md` instead, including
explicit incomplete analysis for uninterpretable rules).
