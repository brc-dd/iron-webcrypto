# Contributing (`v1` Maintenance Branch)

This is the `v1` maintenance branch of `iron-webcrypto`, reserved for non-breaking security, bug, and compatibility fixes. New features belong on `main` (`v3`). For security vulnerabilities, report privately via [GitHub Security Advisories](https://github.com/brc-dd/iron-webcrypto/security/advisories/new) instead of opening a public issue.

## Getting Started

Install [pnpm](https://pnpm.io) 12+ (`devEngines` in `package.json` manages Node.js, Bun, and Deno automatically) and run the checks:

```sh
pnpm check            # format:check + lint (with type-check) + test
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm build            # bundle ESM + CJS + .d.ts/.d.cts into dist/ and run publint
```

All available scripts:

```sh
pnpm build            # bundle ESM + CJS + .d.ts/.d.cts into dist/ and run publint
pnpm check            # format:check + lint (with type-check) + test
pnpm check:only       # format:check + lint
pnpm format           # auto-format with oxfmt
pnpm format:check     # check formatting without modifying files
pnpm lint             # type-aware lint + type-check
pnpm lint:fix         # lint with autofix
pnpm test             # run all tests on Node.js
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm test:watch       # re-run tests on change
pnpm test:bun         # run all tests on Bun
pnpm test:deno        # run all tests on Deno
```

If you use VS Code, install the [Oxc extension](https://marketplace.visualstudio.com/items?itemName=oxc.oxc-vscode) — `.vscode/settings.json` is already configured for formatting, linting, and `tsrs` type checking.

## Codebase Overview

Seven TypeScript modules under `src/` with zero runtime dependencies:

```text
src/
  _crypto.ts      Minimal structural WebCrypto types (`_Crypto`, `_SubtleCrypto`)
  types.ts        Public TypeScript types (`SealOptions`, `Key`, `password`, etc.)
  encoding.ts     Bytes type, lazy UTF-8, base64url, hex, timingSafeEqual, surrogate check
  validate.ts     Node 14 `hasOwn`, cross-realm guards, byte copying, clock reader
  keys.ts         `algorithms`, algorithm resolution, password handling, PBKDF2 derivation
  utils.ts        Public encoding helpers (`stringToBuffer`, `bufferToString`, `base64url*`)
  index.ts        Public Fe26.2 entry (`defaults`, `seal`, `unseal`, helpers, re-exports)

tests/
  suite.mjs       Shared Node 14 / Deno v1-compatible test suite
  index.test.mjs  Main `node:test` / Bun / Deno runner + cross-realm checks
  node-legacy.mjs ESM + CJS runner for Node.js 14–20 and `@peculiar/webcrypto`
  deno-v1.mjs     Deno v1 `mod.ts` runner
  compat-types.ts Type compatibility checks across TypeScript 5.6–5.9
```

Module dependencies form a strict DAG with `_crypto.ts`, `types.ts`, and `encoding.ts` at the bottom and `index.ts` at the top. Keep imports acyclic.

Tests in `tests/suite.mjs` run across three harnesses, so they are written in JavaScript with `// @ts-check` using only syntax and APIs supported by Node.js 14 and Deno 1.

## Guidelines

- Keep changes strictly backwards-compatible with `iron-webcrypto` v1's public API (including the leading `_crypto` argument, utility exports, TypeScript 5.6+ types, and dual ESM/CJS outputs).
- Keep error messages aligned with `@hapi/iron` because downstream consumers match on exact strings.
- `dist/` is committed on `v1` (referenced by `mod.ts` for Deno v1 HTTPS imports). Run `pnpm build` after editing `src/` — CI fails if `git diff --exit-code dist` is non-empty.
- Keep `src/` free of runtime dependencies and Node-only globals (`tsconfig.json` sets `"types": []` and enforces `isolatedDeclarations` and `erasableSyntaxOnly`).
- Annotate top-level pure instantiations (`Object.freeze(...)`, lookup tables, property descriptor lookups) with `/* @__PURE__ */`.
- Formatting and linting are configured in `.oxfmtrc.json` and `.oxlintrc.json` — run `pnpm format` and `pnpm lint` rather than working around rules.
- Use [Conventional Commits](https://www.conventionalcommits.org) so automated changelogs and release PRs stay accurate.
- If you modify `.github/workflows/`, run `gh actions-lock` to update `.github/workflows/actions.lock`.
