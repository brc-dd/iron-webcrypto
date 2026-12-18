# Contributing

Thanks for taking an interest in `iron-webcrypto`. For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Architecture

Eight TypeScript modules under `src/` with zero runtime dependencies:

```text
src/
  errors.ts       IronError, IronErrorCode, and WebCrypto availability check (no internal imports)
  encoding.ts     Bytes type, UTF-8, unpadded/canonical base64url, hex, timingSafeEqual
  validate.ts     Shared argument validators, safe value formatting, and byte copying
  codec.ts        Codec interface and single-pass strict JSON UTF-8 codec (`json`)
  algorithms.ts   55 cipher suites (7 AEADs + 48 Encrypt-then-MAC), wire codes, startup probing
  keys.ts         Key/KDF parsing, sequential master-key derivation, per-ticket salted HKDF
  index.ts        Public Fe26.3 entry (`createSealer`, `Sealer`, re-exports)
  legacy.ts       Public Fe26.2 entry (`defaults`, `seal`, `unseal`, `@hapi/iron` compatibility)

tests/
  fixtures/       Independent reference vectors (`fe26.3.json` from OpenSSL; `fe26.2.json` from @hapi/iron & v2)
  helpers.ts      Shared test constants, assertions, and runtime WebCrypto capability prober
  types.test-d.ts Compile-time type assertions (verified by `deno task type`)
  *.test.ts       One test file per source domain (`errors.test.ts` covers `validate.ts` and `errors.ts`)
```

Module dependencies form a strict DAG with `errors.ts` and `encoding.ts` at the bottom and `index.ts` and `legacy.ts` at the top. Keep imports acyclic.

## Design Principles

1. **Hostile-ticket boundary:** Only the ticket string passed to `unseal` is untrusted. Check `maxLength`, grammar, expiration range, and canonical base64url before any cryptography; inspect only `<alg-code>` and `<key-id>` before authentication; compare expiration with the clock only after authentication; and never attach a `cause` to `INTEGRITY`.
2. **Synchronous snapshotting:** Read and validate every caller argument once, before the first `await`, so concurrent caller mutations cannot cause TOCTOU bugs. Keep `tests/errors.test.ts` passing for proxy, getter, and single-read checks.
3. **Subtract first:** Avoid adding options, exports, or runtime guards without a concrete caller need or attack vector.
4. **Platform first:** Rely on WebCrypto, `TextEncoder`/`TextDecoder`, and native `Uint8Array` base64/hex methods, falling back in pure JS only where Node.js 22/24 lack native methods. Keep runtime dependencies at zero.
5. **Memory hygiene:** Copy caller `Uint8Array` secrets and buffers, never mutate caller buffers, and zero-fill (`fill(0)`) internal copies and per-ticket key material in `finally` blocks.
6. **Tree-shakeability:** Annotate top-level pure instantiations (`new TextEncoder()`, `Object.freeze(...)`, lookup tables, `new Set(...)`) with `/* @__PURE__ */`.
7. **Spec alignment:** Any change to wire format, cryptography, or verification order must update [SPEC.md](SPEC.md) and regenerate independent test vectors in `tests/fixtures/fe26.3.json`.

## Code and Error Conventions

- **Errors:**
  - Wrong JS type throws `TypeError`; right type with an invalid value throws `RangeError`.
  - Operational failures throw `IronError` with one of the 7 existing `IronErrorCode` values.
  - Main-entry messages follow `<subject> must <requirement>[, got <formatted>]` for argument errors and concise sentence case for `IronError`. Never include secrets, salts, `aad`, payloads, or ticket bodies in error messages.
  - Legacy-entry messages must stay aligned with `@hapi/iron` because downstream consumers match on exact message strings. The few exceptions are listed in the README and in the doc comment of `src/legacy.ts`; do not add new ones.
- **TypeScript and formatting:**
  - Strict compiler flags in `deno.json` (`erasableSyntaxOnly`, `exactOptionalPropertyTypes`, `noFallthroughCasesInSwitch`, `noImplicitReturns`, `noUncheckedIndexedAccess`, `noUnusedLocals`, `noUnusedParameters`).
  - Formatting is enforced by `deno fmt` (120-character lines, single quotes, no semicolons, unwrapped Markdown prose).
  - Every public export in `src/index.ts` and `src/legacy.ts` must carry accurate JSDoc passing `deno doc --lint`.

## Local Checks

Requires Deno 2.8+. CI runs on latest Deno, latest Bun, and Node.js 22, 24, and 26.

```sh
deno task check       # format:fail + lint:fail + type + doc:fail + test
deno task format      # auto-format TS, JSON, and Markdown
deno task lint        # lint with autofix
deno task type        # type-check src/ and tests/ (including types.test-d.ts)
deno task doc:fail    # verify JSDoc coverage on public exports
deno task test        # run all tests in shuffled order
```

Run an individual test file with `deno test tests/keys.test.ts`.

## Testing Guidelines

- **Import public entry points:** Tests import from `'iron-webcrypto'` and `'iron-webcrypto/legacy'`, not `../src/...`. `tests/encoding.test.ts` is the sole exception, testing the pure-JS encoding fallbacks directly.
- **Node.js 22 compatibility:** Keep test files free of Deno-only APIs; CI runs the exact same test files across Deno, Node.js, and Bun via [`cross-bdd`](https://github.com/brc-dd/cross-bdd).
- **No global monkey-patching:** Do not replace `Date.now` or `crypto.getRandomValues` globally. Pass time via `now` (`Fe26.3`) or `localtimeOffsetMsec` (`Fe26.2`).
- **No skipped tests:** Use `withSealer` / `runtimeSupports` in `tests/helpers.ts` so every algorithm and KDF is either round-trip tested or verified to reject with `IronError('UNSUPPORTED')`.
- **Table-driven coverage:** Type test tables against public unions (`Algorithm`, `Hash`, `IronErrorCode`) so adding a new algorithm or error code fails type-checking until tests cover it.
- **Track new test files in git:** CI discovers test files via `git ls-files`.
- **Independent fixtures:** Generate `tests/fixtures/fe26.3.json` vectors outside `src/` (for example, using `node:crypto` OpenSSL primitives or Python) so reference tests catch implementation bugs instead of self-confirming.

## Build, CI, and Release

```sh
deno task build      # bundle ESM + .d.ts into dist/ (npm: iron-webcrypto, JSR: @brc-dd/iron)
deno task update     # update dependencies and pinned tooling
deno task release    # bump version, update CHANGELOG.md, commit, and tag
```

- Commits follow [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`) so `deno task release` generates accurate `CHANGELOG.md` entries.
- `.github/workflows/test.yaml` runs the [`cross-bdd`](https://github.com/brc-dd/cross-bdd) workflow: it builds `dist/`, runs `deno task check:only`, and runs the test suite on Deno (against `src/` via `deno.json`), Bun, and Node.js 22, 24, and 26 (against the packed `dist/` tarball).
- Pushing a `v*` tag triggers `.github/workflows/publish.yaml`, which waits for CI, builds `dist/`, and publishes to JSR followed by npm.
