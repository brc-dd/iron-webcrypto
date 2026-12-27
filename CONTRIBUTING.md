# Contributing

Thanks for taking an interest in `iron-webcrypto`. For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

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

Run a single test file with `node --test tests/keys.test.ts`. If you use VS Code, install the [Oxc extension](https://marketplace.visualstudio.com/items?itemName=oxc.oxc-vscode) — `.vscode/settings.json` is already configured for formatting, linting, and `tsrs` type checking.

## Codebase Overview

Eight TypeScript modules under `src/` with zero runtime dependencies:

```text
src/
  errors.ts       IronError, IronErrorCode, WebCrypto availability check
  encoding.ts     Bytes type, UTF-8, base64url, hex, timingSafeEqual
  validate.ts     Argument validators, safe value formatting, byte copying
  codec.ts        Codec interface and strict JSON UTF-8 codec (`json`)
  algorithms.ts   55 cipher suites (7 AEADs + 48 EtM), wire codes, probing
  keys.ts         Key/KDF parsing, master-key derivation, per-ticket HKDF
  index.ts        Public Fe26.3 entry (`createSealer`, `Sealer`, re-exports)
  legacy.ts       Public Fe26.2 entry (`defaults`, `seal`, `unseal`)

tests/
  fixtures/       Independent vectors (OpenSSL for Fe26.3; @hapi/iron/v2)
  helpers.ts      Shared constants, assertions, WebCrypto capability prober
  types.test-d.ts Compile-time type assertions (checked by `pnpm lint`)
  *.test.ts       One suite per domain (`errors.test.ts` covers `validate.ts`)
```

Module dependencies form a strict DAG with `errors.ts` and `encoding.ts` at the bottom and `index.ts` and `legacy.ts` at the top. Keep imports acyclic.

## Design Principles

1. **Hostile-ticket boundary:** Only the ticket string passed to `unseal` is untrusted. Check `maxLength`, grammar, expiration range, and canonical base64url before any cryptography; inspect only `<alg-code>` and `<key-id>` before authentication; compare expiration with the clock only after authentication; and never attach a `cause` to `INTEGRITY`.
2. **Synchronous snapshotting:** Read and validate every caller argument once, before the first `await`, so concurrent caller mutations cannot cause TOCTOU bugs. Keep `tests/errors.test.ts` passing for proxy, getter, and single-read checks.
3. **Subtract first:** Avoid adding options, exports, or runtime guards without a concrete caller need or attack vector.
4. **Platform first:** Rely on WebCrypto, `TextEncoder`/`TextDecoder`, and native `Uint8Array` base64/hex methods, falling back in pure JS only where Node.js 22/24 lack native methods. Keep runtime dependencies at zero.
5. **Memory hygiene:** Copy caller `Uint8Array` secrets and buffers without mutating them, and zero-fill (`fill(0)`) per-ticket HKDF key material (plus its setup probe) and legacy raw key buffer copies in `finally` blocks after their last use. Never zero buffers passed to `crypto.subtle.importKey` while the resulting `CryptoKey` may still be used, since some WebCrypto implementations retain a view of the imported buffer.
6. **Tree-shakeability:** Annotate top-level pure instantiations (`new TextEncoder()`, `Object.freeze(...)`, lookup tables, `new Set(...)`) with `/* @__PURE__ */`.
7. **Spec alignment:** Any change to wire format, cryptography, or verification order must update [SPEC.md](SPEC.md) and regenerate independent test vectors in `tests/fixtures/fe26.3.json`.

## Code Conventions

- **Errors:**
  - Wrong JS type throws `TypeError`; right type with an invalid value throws `RangeError`.
  - Operational failures throw `IronError` with one of the 7 existing `IronErrorCode` values.
  - Main-entry messages follow `<subject> must <requirement>[, got <formatted>]` for argument errors and concise sentence case for `IronError`. Never include secrets, salts, `aad`, payloads, or ticket bodies in error messages.
  - Legacy-entry messages must stay aligned with `@hapi/iron` because downstream consumers match on exact strings. Do not add new exceptions beyond those documented in [README.md](README.md) and `src/legacy.ts`.
- **TypeScript and tooling:**
  - Keep `src/` free of Node-only globals (`tsconfig.json` sets `"types": []` and enforces `isolatedDeclarations` and `erasableSyntaxOnly`; `tests/tsconfig.json` enables `@types/node` for tests).
  - Formatting and linting are configured in `.oxfmtrc.json` and `.oxlintrc.json` — run `pnpm format` and `pnpm lint` rather than working around rules.
  - Public exports in `src/index.ts` and `src/legacy.ts` should carry accurate JSDoc (`tsdown` preserves it in `.d.ts` and strips it from `.js` chunks).

## Testing

- **Import public entry points:** Tests import from `'iron-webcrypto'` and `'iron-webcrypto/legacy'`, not `../src/...` (`package.json` maps `exports` to `src/` locally and `publishConfig.exports` to `dist/` on publish). `tests/encoding.test.ts` is the sole exception, testing the pure-JS encoding fallbacks directly.
- **Cross-runtime `node:test`:** Tests use `node:test` and `node:assert/strict` with zero external test dependencies and run across Node.js 22/24/26/27, Bun, and Deno. Keep tests free of runtime-specific APIs.
- **No global monkey-patching:** Do not replace `Date.now` or `crypto.getRandomValues` globally. Pass time via `now` (`Fe26.3`) or `localtimeOffsetMsec` (`Fe26.2`).
- **No skipped tests:** Use `withSealer` / `runtimeSupports` in `tests/helpers.ts` so every algorithm and KDF is either round-trip tested or verified to reject with `IronError('UNSUPPORTED')`.
- **Table-driven coverage:** Type test tables against public unions (`Algorithm`, `Hash`, `IronErrorCode`) so adding a new algorithm or error code fails type-checking until tests cover it.
- **Independent fixtures:** Generate `tests/fixtures/fe26.3.json` vectors outside `src/` (for example, using `node:crypto` OpenSSL primitives or Python) so reference tests catch implementation bugs instead of self-confirming.

## Pull Requests

- For protocol changes or new public APIs, open an issue first to align on design.
- Use [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `perf:`, `revert:`, `docs:`, `test:`, `refactor:`, `chore:`) so automated changelogs and version bumps stay accurate.
- Make sure `pnpm check` and `pnpm build` pass locally. CI runs `pnpm check:only` plus the test suite on Node.js 22, 24, 26, and 27 and Bun (against both `src/` and built `dist/`), and on Deno.
- If you modify `.github/workflows/`, run `gh actions-lock` to update `.github/workflows/actions.lock`.
