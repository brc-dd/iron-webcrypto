# Contributing to `iron-webcrypto`

This guide covers repository architecture, engineering invariants, testing, and release mechanics for both human contributors and AI coding agents. For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Repository Map

Zero runtime dependencies; ~1,600 lines across 8 strict TypeScript modules in `src/`:

```text
src/
  errors.ts       IronError, IronErrorCode, and WebCrypto availability check (no internal imports)
  encoding.ts     Bytes type, UTF-8, unpadded/canonical base64url, hex, timingSafeEqual
  validate.ts     Shared argument validators, safe value formatting, and byte copying
  codec.ts        Codec interface and single-pass strict JSON UTF-8 codec (`json`)
  algorithms.ts   61 cipher suites (7 AEADs + 54 Encrypt-then-MAC), wire codes, startup probing
  keys.ts         Key/KDF parsing, sequential master-key derivation, per-ticket salted HKDF
  index.ts        Public Fe26.3 entry (`createSealer`, `Sealer`, re-exports)
  legacy.ts       Public Fe26.2 entry (`defaults`, `seal`, `unseal`, `@hapi/iron` compatibility)

tests/
  fixtures/       Independent reference vectors (`fe26.3.json` from OpenSSL; `fe26.2.json` from @hapi/iron & v2)
  helpers.ts      Shared test constants, assertions, and runtime WebCrypto capability prober
  types.test-d.ts Compile-time type assertions (verified by `deno task type`)
  *.test.ts       One test file per source domain (`errors.test.ts` covers `validate.ts` and `errors.ts`)
```

Module dependencies form a strict DAG (`errors.ts` and `encoding.ts` at the bottom; `index.ts` and `legacy.ts` at the top). Keep it acyclic.

## Design Invariants

Preserve these invariants across all changes:

1. **Hostile-ticket boundary:** Only the ticket string passed to `unseal` is untrusted. Check `maxLength` and grammar first, inspect only `<alg-code>` and `<key-id>` before authentication, authenticate before checking expiration, and never attach a `cause` to `INTEGRITY`.
2. **Synchronous snapshotting:** Read and validate every caller argument once, before the first `await`, so concurrent caller mutations cannot cause TOCTOU bugs. Verify this with `tests/errors.test.ts` (proxy/getter/single-read tests).
3. **Subtract first:** Do not add options, exports, or runtime guards without a concrete caller need or attack vector.
4. **Platform first:** Rely on WebCrypto, `TextEncoder`/`TextDecoder`, and native `Uint8Array` base64/hex methods, falling back in pure JS only where Node.js 22/24 lack native methods. Keep runtime dependencies at zero.
5. **Memory hygiene:** Copy caller `Uint8Array` secrets/buffers, never mutate caller buffers, and zero-fill (`fill(0)`) internal copies and per-ticket key material in `finally` blocks.
6. **Tree-shakeability:** Annotate top-level pure instantiations (`new TextEncoder()`, `Object.freeze(...)`, lookup tables, `new Set(...)`) with `/* @__PURE__ */`.
7. **Spec alignment:** Any change to wire format, cryptography, or verification order MUST update [SPEC.md](SPEC.md) and regenerate independent test vectors in `tests/fixtures/fe26.3.json`.

## Error & Style Conventions

- **Errors:**
  - Wrong JS type -> `TypeError`. Right type, invalid value -> `RangeError`.
  - Operational failures -> `IronError` with one of the 7 existing `IronErrorCode` values. Do not add new codes lightly.
  - Main-entry messages follow `<subject> must <requirement>[, got <formatted>]` for argument errors and concise sentence case for `IronError`. Never include secrets, salts, `aad`, payloads, or ticket bodies in messages.
  - Legacy-entry messages MUST remain aligned with `@hapi/iron` because downstream consumers match on exact message strings.
- **TypeScript & Formatting:**
  - Strict compiler flags in `deno.json` (`erasableSyntaxOnly`, `exactOptionalPropertyTypes`, `noFallthroughCasesInSwitch`, `noImplicitReturns`, `noUncheckedIndexedAccess`, `noUnusedLocals`, `noUnusedParameters`).
  - Formatting is enforced by `deno fmt` (120-char lines, single quotes, no semicolons, unwrapped Markdown prose).
  - Every public export in `src/index.ts` and `src/legacy.ts` must carry accurate JSDoc passing `deno doc --lint`.

## Local Development & Checks

Requires Deno 2.8+ (CI runs latest Deno, latest Bun, and Node.js 22, 24, and 26).

```sh
deno task check                               # format:fail + lint:fail + type + doc:fail + test
deno task format                              # auto-format TS, JSON, and Markdown
deno task lint                                # lint with autofix
deno task type                                # type-check src/ and tests/ (including types.test-d.ts)
deno task doc:fail                            # verify JSDoc coverage on public exports
deno task test                                # run all tests in shuffled order
```

Run a single test file with `deno test tests/keys.test.ts`.

## Testing Rules

- **Import public entry points:** Tests import from `'iron-webcrypto'` and `'iron-webcrypto/legacy'`, not `../src/...`. The sole exception is `tests/encoding.test.ts`, which directly verifies fallback encoding helpers.
- **Node.js 22 compatibility:** Keep test files compatible with Node.js 22 (no Deno-only APIs in tests) because CI executes the exact same test files across Deno, Node.js, and Bun via [`cross-bdd`](https://github.com/brc-dd/cross-bdd).
- **No global monkey-patching:** Do not replace `Date.now` or `crypto.getRandomValues` globally. Inject time via `now` (`Fe26.3`) or `localtimeOffsetMsec` (`Fe26.2`).
- **No skipped tests:** Use `withSealer` / `runtimeSupports` in `tests/helpers.ts` so every algorithm/KDF is either round-trip tested or verified to reject with `IronError('UNSUPPORTED')`.
- **Table-driven coverage:** Type test tables against public unions (`Algorithm`, `Hash`, `IronErrorCode`) so adding a new algorithm or error code causes a compile-time error until tests cover it.
- **Track new test files in git:** CI discovers test files via `git ls-files`.
- **Independent fixtures:** Generate `tests/fixtures/fe26.3.json` vectors outside `src/` (e.g., using `node:crypto` OpenSSL bindings or Python) so reference tests catch implementation bugs rather than self-confirming.

## Build, CI, and Release

```sh
deno task build      # bundle ESM + .d.ts into dist/ (npm: iron-webcrypto, JSR: @brc-dd/iron)
deno task update     # update dependencies and pinned tooling
deno task release    # bump version, update CHANGELOG.md, commit, and tag
```

- Commits follow [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`) so `deno task release` generates accurate `CHANGELOG.md` entries.
- `.github/workflows/test.yaml` builds `dist/` and runs the full test suite against the packed package on Deno, Bun, and Node.js 22, 24, and 26.
- Pushing a `v*` tag triggers `.github/workflows/publish.yaml`, which waits for CI, builds `dist/`, and publishes to JSR followed by npm.
