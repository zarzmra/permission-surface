# Contributing to permission-surface

Thank you for improving local AI-agent security audits.

## Before you start

1. Read [CLA.md](CLA.md). Every pull request must include this sentence in the description:

   > I have read CLA.md and I agree to it.

2. Open an issue for larger changes so we can align on direction.

## Development setup

```bash
git clone https://github.com/zarzmra/permission-surface.git
cd permission-surface
pnpm install
pnpm test
pnpm lint
```

Use Node.js 20+ and pnpm. Keep changes focused: one concern per pull request.

## Architecture guidelines

- CLI entrypoints stay thin. Detection and scoring logic lives in pure modules.
- Never hardcode secrets, API keys or machine-specific paths.
- All configuration comes from flags, config files or environment variables.
- New detectors must be pure functions with clear inputs/outputs and unit tests.
- Avoid side effects outside of explicit report writers.

## Pull request checklist

- [ ] CLA sentence present in the PR body
- [ ] Tests pass
- [ ] Lint passes
- [ ] No secrets or hardcoded credentials introduced
- [ ] Documentation updated if behavior changed

## Code of conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
