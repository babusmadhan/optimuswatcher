# Contributing to Optimus Watcher

Thank you for helping improve Optimus Watcher. Contributions may include bug fixes, security-rule improvements, documentation, tests, accessibility, performance work, and new integrations.

## Before you start

1. Read the [README](README.md), [Code of Conduct](CODE_OF_CONDUCT.md), and [Security Policy](SECURITY.md).
2. Search existing Issues and Discussions before opening a new one.
3. For substantial changes, open an issue or Discussion first so the scope can be agreed.
4. Never publish a vulnerability or exploit details in a public issue. Follow `SECURITY.md`.

## Development environment

The repository is a pnpm monorepo. The currently documented prerequisites are:

- Node.js 20 or later
- pnpm 9.15.4 (enable Corepack with `corepack enable`)
- Windows is required for the native Windows installer workflow.
- Android Studio and the Android SDK are needed only for Android work.

```bash
corepack enable
pnpm --version
pnpm install
pnpm -r test
pnpm -r typecheck
pnpm -r build
```

To start the desktop application:

```bash
pnpm start:desktop
```

See the README for additional commands and platform-specific notes. If a command fails, include the exact command, OS, Node and pnpm versions, and the relevant error excerpt in your issue.

## Branch and commit conventions

- Create a focused branch from `main`, for example `fix/cookie-mask` or `docs/beta-guide`.
- Keep pull requests small and focused.
- Use clear commit messages such as `fix: mask authorization header in export`.
- Do not commit generated installers, build output, local databases, `.env` files, API keys, tokens, browser profiles, or personal browsing data.

## Pull request checklist

- [ ] The change solves an issue or explains its motivation.
- [ ] Tests were added or updated where appropriate.
- [ ] `pnpm -r test` passes.
- [ ] `pnpm -r typecheck` passes.
- [ ] `pnpm -r build` passes.
- [ ] Documentation and screenshots are updated if behavior changes.
- [ ] No secrets, personal data, or real target data are included.
- [ ] Security and privacy implications are described.
- [ ] The PR states any limitations or follow-up work.

If a check cannot be run, explain why and provide the output. Do not claim a check passed if it was not run.

## Security-sensitive changes

Changes involving request replay, URL parsing, network access, SSRF defenses, scope authorization, TLS validation, credential redaction, Electron IPC, storage, or AI data flows require extra care.

- Preserve deny-by-default behavior.
- Do not weaken scope checks or TLS validation to make a test pass.
- Add regression tests for security fixes.
- Use local labs and synthetic data.
- Never add a feature that silently sends browsing history, cookies, credentials, or request bodies to a remote service.
- Cloud AI and external threat-intelligence features must remain explicitly opt-in and clearly disclose what data is sent.

## Review process

Maintainers may request changes, tests, documentation, or a narrower scope. A pull request is merged only after review and required checks pass. By contributing, you agree that your contribution is submitted under the repository's Apache-2.0 license.
