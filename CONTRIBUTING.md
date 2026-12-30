# Contributing (`v2` Maintenance Branch)

This is the `v2` maintenance branch of `iron-webcrypto`, reserved for non-breaking security, bug, and compatibility fixes. New features belong on `main` (`v3`). For security vulnerabilities, report privately via [GitHub Security Advisories](https://github.com/brc-dd/iron-webcrypto/security/advisories/new) instead of opening a public issue.

## Getting Started

Install [pnpm](https://pnpm.io) 12+ (`devEngines` in `package.json` manages Node.js, Bun, and Deno automatically) and run the checks:

```sh
pnpm check            # format:check + lint (with type-check) + test
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm build            # bundle ESM + .d.ts into dist/ and run publint
```

All available scripts:

```sh
pnpm build            # bundle ESM + .d.ts into dist/ and run publint
pnpm check            # format:check + lint (with type-check) + test
pnpm check:only       # format:check + lint
pnpm format           # auto-format with oxfmt
pnpm format:check     # check formatting without modifying files
pnpm lint             # type-aware lint + type-check (including types.test-d.ts)
pnpm lint:fix         # lint with autofix
pnpm test             # run all tests on Node.js
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm test:watch       # re-run tests on change
pnpm test:bun         # run all tests on Bun
pnpm test:deno        # run all tests on Deno
```

If you use VS Code, install the [Oxc extension](https://marketplace.visualstudio.com/items?itemName=oxc.oxc-vscode) — `.vscode/settings.json` is already configured for formatting, linting, and `tsrs` type checking.

## Codebase Overview

Six TypeScript modules under `src/` with zero runtime dependencies:

```text
src/
  types.ts        Public TypeScript types (`SealOptions`, `Key`, `password`, etc.)
  encoding.ts     Bytes type, UTF-8 (strict and lossy), base64url, hex
  validate.ts     WebCrypto check, cross-realm guards, byte copying, clock reader
  codec.ts        Lossless JSON serializer and redacted JSON parser
  keys.ts         `algorithms`, algorithm resolution, password handling, PBKDF2 derivation
  index.ts        Public Fe26.2 entry (`defaults`, `seal`, `unseal`, helpers, re-exports)

tests/
  index.test.mjs  Cross-runtime test suite (Node.js, Bun, Deno)
  types.test-d.ts Compile-time type assertions (checked by `pnpm lint`)
```

Module dependencies form a strict DAG with `types.ts`, `encoding.ts`, and `codec.ts` at the bottom and `index.ts` at the top. Keep imports acyclic.

Tests are written in JavaScript with `// @ts-check` because CI also runs them on Node.js 20, which does not execute TypeScript natively.

## Guidelines

- Keep changes strictly backwards-compatible with `iron-webcrypto` v2's public API and exports.
- Keep error messages aligned with `@hapi/iron` because downstream consumers match on exact strings.
- Keep `src/` free of runtime dependencies and Node-only globals (`tsconfig.json` sets `"types": []` and enforces `isolatedDeclarations` and `erasableSyntaxOnly`).
- Annotate top-level pure instantiations (`new TextEncoder()`, `Object.freeze(...)`, lookup tables, property descriptor lookups) with `/* @__PURE__ */`.
- Formatting and linting are configured in `.oxfmtrc.json` and `.oxlintrc.json` — run `pnpm format` and `pnpm lint` rather than working around rules.
- Use [Conventional Commits](https://www.conventionalcommits.org) so automated changelogs and release PRs stay accurate.
- If you modify `.github/workflows/`, run `gh actions-lock` to update `.github/workflows/actions.lock`.
