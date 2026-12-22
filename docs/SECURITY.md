# Security model

Read-only by design: no file modification, no command execution from
configuration, no MCP connections, no telemetry, no uploads. Secret values are
masked by Secretlint (`maskSecrets`) and redacted again before display.
Sensitive files (`.env*` except `.env.example`, private keys, credentials) are
reported by name; their contents are never read. Symlinks inside the tree are
not followed; escaping ones are reported (AG008) and never read, internal ones
are listed as not audited. Files over 1 MiB, directories deeper than 12,
gitignored sensitive/config files (including inside gitignored
directories), uninterpretable `.gitignore` rules, and unparseable configs
are listed as not audited with a reason (`complete: false`) and force exit
code 1. This covers what the tool recognizes: a format or location that is not
in `docs/SUPPORTED-CONFIGURATIONS.md` goes unnoticed. `.gitignore`
handling follows Git semantics as documented in `docs/GITIGNORE.md`; a sensitive or configuration file hidden by
`.gitignore` never silently disappears from the audit. Evidence redaction also
covers generic secret-shaped tokens in server/tool names, path segments, host
labels, and file names. Control characters and bidirectional overrides in
names are shown as U+FFFD, so scanned content cannot alter the report.

This is not a certified security product, and a clean result is not proof that
a configuration is safe. It checks the patterns in `docs/RULES.md`, in the
files and formats of `docs/SUPPORTED-CONFIGURATIONS.md`; the behavior of hooks, scripts and
the servers themselves, and git history, are out of scope. Hooks are never
executed, and one whose effect is not fixed by the configuration keeps the
analysis incomplete (`docs/HOOKS.md`).
