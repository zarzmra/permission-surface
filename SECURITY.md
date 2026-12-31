# Security Policy

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability reporting. Do not open a public issue until reviewed.

Include version, steps to reproduce and impact.

## In scope

- False negatives that hide real secrets or dangerous permissions
- Path traversal while scanning local agent configs
- Command injection or arbitrary code execution triggered by the tool itself
- Logging or printing secrets found during an audit in an unsafe way

## Out of scope

- Running the tool against untrusted directories (it reads local files)
- Limitations of pattern-based secret detection (heuristic by nature)

## Supported versions

Only the latest release receives security fixes.

Maintained by zarzmra.
