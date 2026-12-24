# Contributing (`v1` Maintenance Branch)

This is the `v1` maintenance branch of `iron-webcrypto`, reserved for non-breaking security, bug, and compatibility fixes. New features belong on `main` (`v3`).

## Getting Started

Install [pnpm](https://pnpm.io) 12+ (`devEngines` in `package.json` manages Node.js, Bun, and Deno automatically) and run the checks:

```sh
pnpm check            # format:check + lint (with type-check) + test
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm build            # bundle ESM + CJS + .d.ts/.d.cts into dist/ and run publint
```

All available scripts:

```sh
pnpm format           # auto-format with oxfmt
pnpm format:check     # check formatting without modifying files
pnpm lint             # type-aware lint + type-check
pnpm lint:fix         # lint with autofix
pnpm check:only       # format:check + lint
pnpm test             # run all tests on Node.js
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm test:watch       # re-run tests on change
pnpm test:bun         # run all tests on Bun
pnpm test:deno        # run all tests on Deno
```

## Guidelines

- Keep changes strictly backwards-compatible with `iron-webcrypto` v1's public API (including the leading `_crypto` argument, utility exports, and dual ESM/CJS outputs).
- Keep `src/` free of runtime dependencies and Node-only globals (`tsconfig.json` leaves `types` empty and enforces `isolatedDeclarations` and `erasableSyntaxOnly`).
- Formatting and linting are configured in `.oxfmtrc.json` and `.oxlintrc.json`.
- Use [Conventional Commits](https://www.conventionalcommits.org) so automated changelogs and release PRs stay accurate.
- If you modify `.github/workflows/`, run `gh actions-lock` to update `.github/workflows/actions.lock`.
