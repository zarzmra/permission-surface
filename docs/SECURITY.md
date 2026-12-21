# Security model

Read-only by design: no file modification, no command execution from
configuration, no MCP connections, no telemetry, no uploads. Secret values are
masked by Secretlint (`maskSecrets`) and redacted again before display.
Sensitive files (`.env*` except `.env.example`, private keys, credentials) are
reported by name; their contents are never read. Symlinks escaping the scanned
root are reported (AG008) and not followed. Files over 1 MiB and depth over 12
are skipped by default.
