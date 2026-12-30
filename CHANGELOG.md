# Changelog

## [2.0.3](https://github.com/brc-dd/iron-webcrypto/compare/v2.0.2...v2.0.3) (2026-12-30)

> Upgrading from `1.2.1` or `2.0.0`? See the [Upgrade Guide (#61)](https://github.com/brc-dd/iron-webcrypto/issues/61) for a complete breakdown of changes, benchmarks, and migration steps.

### Documentation & Internal

- **Documentation & JSDoc:** Rewrote and aligned `README.md`, `CONTRIBUTING.md`, and public JSDoc with `main` and `v1` (including structured options, passwords, helpers, and error tables).
- **Internal cleanup:** Reorganized `src/` into aligned modules (`types.ts`, `encoding.ts`, `validate.ts`, `codec.ts`, `keys.ts`, `index.ts`) and grouped the test suite by domain with no runtime or API changes.

## [2.0.2](https://github.com/brc-dd/iron-webcrypto/compare/v2.0.1...v2.0.2) (2026-12-29)

### Security

- **Reject unpaired UTF-16 surrogates in `seal()`, `encrypt()`, and `decrypt()`:** Check `isWellFormed()` on `JSON.rawJSON()` values, custom `encode` return values, and string `data` inputs (matching `hmacWithPassword()`) so lone surrogates fail instead of silently turning into `U+FFFD`.
- **Require explicit `iv` and `salt` in `decrypt()`:** Throw `'Missing iv'` when `options.iv` is omitted and `'Missing salt'` for string passwords when `options.salt` is missing or empty, instead of generating random values and returning garbled plaintext.
- **Harden `pickStepOptions()` against `Object.prototype` pollution:** Include own `salt: undefined` and `iv: undefined` properties so `seal()` cannot inherit `salt`/`iv` from a polluted prototype.
- **Reject arrays with `toJSON`:** Reject arrays carrying an own or inherited `toJSON` property in the default lossless JSON serializer instead of silently ignoring the method.

### Bug Fixes

- **Cross-realm plain objects and `Uint8Array` keys:** Accept plain objects and `Uint8Array` secrets, IVs, and data created in other JavaScript realms (e.g., Next.js edge routes, `node:vm`, Jest ESM) while rejecting non-plain objects and forged null-prototype classes.
- **Restore `main` field in published `package.json`:** Re-added `"main": "./dist/index.js"` in `publishConfig` so tools and TypeScript `moduleResolution: "node"` that ignore `exports` resolve the package again.
- **`JSON.rawJSON()` support:** Emit well-formed `JSON.rawJSON()` values verbatim in the default lossless JSON serializer instead of serializing them as `{ rawJSON }` objects.
- **Validate custom `encode` return type:** Reject non-string return values from custom `encode` (e.g., binary `Uint8Array` from MessagePack/CBOR) with `TypeError('Encoded value must be a string')` before encryption instead of sealing an unreadable ticket.
- **Error prefix, input snapshotting, and Proxy compatibility:** Return `'Cannot find password: [invalid]'` for unknown non-`\w+` key IDs (preserving `Cannot find password:` prefix matching without reflecting untrusted input), snapshot `data` and `options.algorithm` before `await` in `encrypt()`/`decrypt()`, and avoid `Symbol.toStringTag` reads in `isArrayBuffer()` so `Proxy` key maps with string-only `get` traps work.

### Performance Improvements

- **Faster lossless JSON serialization & base64url decoding:** Ported the optimized strict JSON serializer, faster base64url decoding (`tryDecodeBase64url` with >96-char native threshold and hoisted native options), and direct `sealed.slice()` for `macBaseString` in `unseal()`.

### Types & Documentation

- **Restore `exactOptionalPropertyTypes` compatibility:** Kept `SealOptions.encode` and `SealOptions.decode` without explicit `| undefined` (matching `2.0.0`).
- **Documentation:** Added a base64url wrapper example for binary custom encoders (MessagePack/CBOR), warned that `encrypt()`/`decrypt()` are unauthenticated primitives, noted recursive nesting-depth behavior, and noted that defense against a polluted `Object.prototype` is out of scope.

### Notes

- `timestampSkewSec: null` (not permitted by TypeScript types) is treated as unset (`60` seconds, matching `2.0.1`) rather than `0` as in `2.0.0`; pass numeric `0` explicitly for zero skew.
- Tickets created on `2.0.0` with `saltBits` 1–7 stored empty salts (`""`) which `2.0.1`+ cannot read (`iron-webcrypto/legacy` in v3 reads them).

## [2.0.1](https://github.com/brc-dd/iron-webcrypto/compare/v2.0.0...v2.0.1) (2026-12-28)

### Security

- **Canonical MAC verification & digest length check:** Decode the ticket HMAC strictly in canonical unpadded base64url (rejecting padding, whitespace, non-base64url characters, non-zero trailing bits, and non-32-byte tags before PBKDF2) and throw `'Bad hmac value'` consistently.
- **Reject non-empty `hmacSalt` for raw integrity keys:** `unseal()` now rejects tickets with a non-empty `hmacSalt` when using a raw `Uint8Array` integrity key, closing a ticket malleability vector.
- **Prototype-chain & algorithm role hardening:** Use `Object.hasOwn` for password maps and algorithm lookups so inherited prototype properties are never resolved, and enforce encryption vs. integrity algorithm roles at runtime.
- **Prevent static `iv`/`salt` reuse & option mutation:** Synchronously extract only `{ algorithm, saltBits, iterations, minPasswordlength }` from `options.encryption` and `options.integrity` in `seal()` and `unseal()`, ignoring any stray `iv`/`salt` properties and snapshotting options before `await`.
- **Expiration bypass fix:** Default omitted `timestampSkewSec` to `60` and reject non-finite values instead of silently disabling expiration checks.
- **Sanitize and bound missing password IDs in errors:** In `unseal()`, reject non-`\w+` missing password IDs with `'Invalid password id'` and truncate valid missing IDs over 64 characters in `'Cannot find password: ...'`. In `seal()`, reject non-string `password.id`.
- **Stop leaking decrypted plaintext in `JSON.parse` errors:** `unseal()` now throws `'Failed parsing sealed object JSON'` with a generic `SyntaxError` `cause` instead of embedding engine parser snippets of the decrypted payload.
- **Strict UTF-8 decoding in `unseal()` & BOM preservation:** Reject invalid UTF-8 plaintext in `unseal()` (`fatal: true`) and pass `ignoreBOM: true` to both decoders so leading `U+FEFF` is preserved in `decrypt()` and `unseal()`.
- **Reject unpaired UTF-16 surrogates in `hmacWithPassword()`:** Throw `TypeError` on non-string or ill-formed UTF-16 `data` (`!data.isWellFormed()`) so strings differing only in lone surrogates / `U+FFFD` cannot collide to the same digest.
- **Strict base64url decoding for `iv` and ciphertext:** Reject whitespace, padding, and non-base64url characters (`+`/`/`) in `decodeBase64url()`.
- **Buffer snapshotting, secret zeroing & least-privilege usages:** Synchronously snapshot `Uint8Array` passwords, `iv`, and `data` into fresh `ArrayBuffer`-backed views before any `await` (preventing TOCTOU mutation and supporting `SharedArrayBuffer`-backed inputs), zero temporary raw key copies in `finally` blocks of `seal()`, `unseal()`, `decrypt()`, and `hmacWithPassword()`, and request minimal `KeyUsage` sets in `seal()`/`unseal()`.
- **Bound ticket splitting in `unseal()`:** Cap `sealed.split('*', 9)` and throw `'Incorrect number of sealed components'` on non-string inputs.

### Bug Fixes

- **Raw HMAC keys longer than 32 bytes:** Omit `length` on raw HMAC `importKey` calls so raw integrity keys over 32 bytes work and use all key bytes (matching `@hapi/iron` and RFC 2104).
- **Cross-realm `ArrayBuffer` support in `encodeBase64url()`:** Replace `instanceof ArrayBuffer` with `ArrayBuffer.isView()` so `crypto.subtle.sign` buffers from other realms (e.g., `vm` sandboxes or edge shims) do not emit empty MACs.
- **Fractional `ttl` and `localtimeOffsetMsec`:** Floor timestamps in `seal()` (`Math.floor`) so fractional values no longer produce non-integer expirations rejected by `unseal()`, and validate `ttl` (`< 1e21`, finite) and `localtimeOffsetMsec` (finite).
- **`randomBits()` and `saltBits` rounding & validation:** Round up non-multiples of 8 with `Math.ceil(bits / 8)` instead of truncating, and reject non-finite or `< 1` bit counts with `'Invalid random bits count'`.
- **Single-pass lossless JSON serialization:** Rewrite `losslessJsonStringify` as a single traversal so getters are read at most once and sparse array holes are checked via `Object.hasOwn` instead of inheriting from `Array.prototype`.
- **Stricter option and input validation:** Check WebCrypto availability upfront with a clear error; validate plain-object `options`/`encryption`/`integrity`, safe-integer `iterations` (`1`–`2^32 - 1`) and `minPasswordlength` (`>= 0`, defaulting to `0`), `Uint8Array` `iv`, string/`Uint8Array` `data`, and function `encode`/`decode`. Allow `{ secret: undefined, encryption, integrity }` to fall back to `encryption`/`integrity`.

### Performance Improvements

- **Parallel key derivation & shared PBKDF2 base key:** Derive encryption and integrity keys concurrently in `seal()` and reuse one imported PBKDF2 base key across both steps in `seal()` and `unseal()` when sharing a string password.
- **Faster lossless JSON validation:** Single-pass serialization avoiding per-key `Reflect.getOwnPropertyDescriptor` lookups.
- **Per-method native ES2025 fast paths:** Check `toBase64`, `fromBase64`, and `toHex` individually with fast lookup-table pure-JS fallbacks, and reject malformed MACs / raw-key `hmacSalt` before PBKDF2.

### Packaging & Licensing

- **Zero runtime dependencies:** Removed `uint8array-extras` in favor of a self-contained `src/encoding.ts`.
- **Package metadata & licensing:** Added `"sideEffects": false` and `"./package.json"` to `exports`, and shipped `THIRD_PARTY_LICENSES.md` with the `@hapi/iron` BSD-3-Clause notice in both npm and JSR packages.

## [2.0.0](https://github.com/brc-dd/iron-webcrypto/compare/v1.2.1...v2.0.0) (2025-11-25)

### ⚠ BREAKING CHANGES

- Refer [migration guide](https://github.com/brc-dd/iron-webcrypto#from-iron-webcrypto-v1-to-v2) for details.

### Features

- rewrite ([#17](https://github.com/brc-dd/iron-webcrypto/issues/17)) ([ecc86a6](https://github.com/brc-dd/iron-webcrypto/commit/ecc86a606dfeb5ab2eebf58ff37f71262cecce6c))

## [1.2.1](https://github.com/brc-dd/iron-webcrypto/compare/v1.2.0...v1.2.1) (2024-05-09)

### Bug Fixes

- **jsr:** remove slow types ([3901f3a](https://github.com/brc-dd/iron-webcrypto/commit/3901f3aaa42e80b5278abf3aa61b2b86ad6b63cf))

## [1.2.0](https://github.com/brc-dd/iron-webcrypto/compare/v1.1.1...v1.2.0) (2024-05-09)

### Bug Fixes

- broken aes-128-ctr mode ([8356294](https://github.com/brc-dd/iron-webcrypto/commit/83562949acf36f80266af995fe151ca23db90254))

## [1.1.1](https://github.com/brc-dd/iron-webcrypto/compare/v1.1.0...v1.1.1) (2024-04-20)

### Bug Fixes

- **types:** it wrongfully allowed using digest algorithms in encryption options ([3f72198](https://github.com/brc-dd/iron-webcrypto/commit/3f7219847e3582bb9c8f817e2af8244f96435786))

## [1.1.0](https://github.com/brc-dd/iron-webcrypto/compare/v1.0.0...v1.1.0) (2024-03-09)

## [1.0.0](https://github.com/brc-dd/iron-webcrypto/compare/v0.10.1...v1.0.0) (2023-10-14)

## [0.10.1](https://github.com/brc-dd/iron-webcrypto/compare/v0.10.0...v0.10.1) (2023-09-01)

### Bug Fixes

- **deno:** types not being pickup ([f0793da](https://github.com/brc-dd/iron-webcrypto/commit/f0793da3bf603594d1b3a98a699e4554ac8f44ca))

## [0.10.0](https://github.com/brc-dd/iron-webcrypto/compare/v0.9.0...v0.10.0) (2023-09-01)

## [0.9.0](https://github.com/brc-dd/iron-webcrypto/compare/v0.8.2...v0.9.0) (2023-09-01)

### Bug Fixes

- **types:** prevent false ts errors with node webcrypto ([a0f1b6e](https://github.com/brc-dd/iron-webcrypto/commit/a0f1b6eac53a7b591c24f4166aaf6874cbb0c203))

## [0.8.2](https://github.com/brc-dd/iron-webcrypto/compare/v0.8.1...v0.8.2) (2023-08-29)

## [0.8.1](https://github.com/brc-dd/iron-webcrypto/compare/v0.8.0...v0.8.1) (2023-08-29)

## [0.8.0](https://github.com/brc-dd/iron-webcrypto/compare/0.7.1-5-ge4563a832d3b1670a963190f77822297c703eaeb...v0.8.0) (2023-07-17)

## [0.7.1](https://github.com/brc-dd/iron-webcrypto/compare/0.7.0...0.7.1) (2023-06-26)

## [0.7.0](https://github.com/brc-dd/iron-webcrypto/compare/0.6.0...0.7.0) (2023-04-22)

## [0.6.0](https://github.com/brc-dd/iron-webcrypto/compare/0.5.0...0.6.0) (2023-03-14)

### Bug Fixes

- **types:** emit .d.cts files and fix export map ([d1cb1e6](https://github.com/brc-dd/iron-webcrypto/commit/d1cb1e64da7444d9f87d06ce3af9fd5bd8609ea0))

## [0.5.0](https://github.com/brc-dd/iron-webcrypto/compare/0.4.0...0.5.0) (2023-02-11)

## [0.4.0](https://github.com/brc-dd/iron-webcrypto/compare/0.3.1...0.4.0) (2023-02-07)

### Features

- drop dependency on buffer and use standard uint8array ([#5](https://github.com/brc-dd/iron-webcrypto/issues/5)) ([285bfd9](https://github.com/brc-dd/iron-webcrypto/commit/285bfd962553cc6996562887271ac5350a8b7028))

## [0.3.1](https://github.com/brc-dd/iron-webcrypto/compare/0.3.0...0.3.1) (2023-02-07)

### Bug Fixes

- group exports to default ([45f96d5](https://github.com/brc-dd/iron-webcrypto/commit/45f96d50901097056d1382740db424aa3d492971))

## [0.3.0](https://github.com/brc-dd/iron-webcrypto/compare/0.2.7...0.3.0) (2023-02-07)

### Bug Fixes

- don't polyfill buffer on node ([#4](https://github.com/brc-dd/iron-webcrypto/issues/4)) ([421c853](https://github.com/brc-dd/iron-webcrypto/commit/421c85378785130b93ac13848827d7e850e641fe))

## [0.2.7](https://github.com/brc-dd/iron-webcrypto/compare/0.2.6...0.2.7) (2022-12-17)

### Bug Fixes

- reorder exports to move types to top ([e3bb1cb](https://github.com/brc-dd/iron-webcrypto/commit/e3bb1cbe4dd465c4a29c335577dea06b7775210c))

## [0.2.6](https://github.com/brc-dd/iron-webcrypto/compare/0.2.5...0.2.6) (2022-11-20)

## [0.2.5](https://github.com/brc-dd/iron-webcrypto/compare/0.2.4...0.2.5) (2022-09-09)

### Bug Fixes

- return null if decrypted string is empty ([a87ed60](https://github.com/brc-dd/iron-webcrypto/commit/a87ed601aacd342d287c1ccf1b92dd1fec047d7c))

### Performance Improvements

- use interfaces instead of types ([e898dbf](https://github.com/brc-dd/iron-webcrypto/commit/e898dbf2138549f253117a0d6b500bd5b0332ea5))

## [0.2.4](https://github.com/brc-dd/iron-webcrypto/compare/0.2.3...0.2.4) (2022-09-01)

### Bug Fixes

- include module bundle ([029bca0](https://github.com/brc-dd/iron-webcrypto/commit/029bca0d91984114319ac2db7b8348adc81c3470))

## [0.2.3](https://github.com/brc-dd/iron-webcrypto/compare/0.2.2...0.2.3) (2022-09-01)

### Bug Fixes

- typo in exports field ([0cd9032](https://github.com/brc-dd/iron-webcrypto/commit/0cd9032f14327775fff2ce4e06c502f4e2b764c1))

## [0.2.2](https://github.com/brc-dd/iron-webcrypto/compare/0.2.1...0.2.2) (2022-08-28)

## [0.2.1](https://github.com/brc-dd/iron-webcrypto/compare/0.2.0...0.2.1) (2022-08-28)

### Performance Improvements

- externalize buffer and re-export all types ([df68feb](https://github.com/brc-dd/iron-webcrypto/commit/df68feb7d8bcfffe7f66769c15821ece1c2f1d47))

## [0.2.0](https://github.com/brc-dd/iron-webcrypto/compare/0.1.0...0.2.0) (2022-08-27)

## [0.1.0](https://github.com/brc-dd/iron-webcrypto/compare/0.0.2...0.1.0) (2022-06-08)

### Features

- rely on manual dependency injection ([2c79346](https://github.com/brc-dd/iron-webcrypto/commit/2c793463c7dffb56e4fa13ac66af063adc745771))

### [0.0.2](https://github.com/brc-dd/iron-webcrypto/compare/0.0.1...0.0.2) (2022-06-08)

### Bug Fixes

- make esbuild think @peculiar/webcrypto is external ([fe10385](https://github.com/brc-dd/iron-webcrypto/commit/fe1038559b078e06b9fbdf2844759a1db759e7ad))

### 0.0.1 (2022-05-19)

### Features

- init ([984a515](https://github.com/brc-dd/iron-webcrypto/commit/984a515371c747a9528e0df90c8058ee232fc5cc))
