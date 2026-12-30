# Changelog

## [1.2.4](https://github.com/brc-dd/iron-webcrypto/compare/v1.2.3...v1.2.4) (2026-12-30)

> Upgrading from `1.2.1` or `2.0.0`? See the [Upgrade Guide (#61)](https://github.com/brc-dd/iron-webcrypto/issues/61) for a complete breakdown of changes, benchmarks, and migration steps.

### Documentation & Internal

- **Documentation & JSDoc:** Rewrote and aligned `README.md`, `CONTRIBUTING.md`, and public JSDoc with `main` and `v2` (including WebCrypto provider, options, passwords, helpers, and error tables).
- **Internal cleanup:** Reorganized `src/` into aligned modules (`_crypto.ts`, `types.ts`, `encoding.ts`, `validate.ts`, `keys.ts`, `utils.ts`, `index.ts`), rebuilt `dist/`, and grouped `tests/suite.mjs` by domain with no runtime or API changes.

## [1.2.3](https://github.com/brc-dd/iron-webcrypto/compare/v1.2.2...v1.2.3) (2026-12-29)

### Security

- **Reject unpaired UTF-16 surrogates in `encrypt()`, `decrypt()`, and `seal()`:** Check `isWellFormedString()` on string `data` inputs and serialized payloads (covering `JSON.rawJSON()` lone surrogates, matching `hmacWithPassword()`) so unpaired surrogates fail instead of silently turning into `U+FFFD`.
- **Require explicit `iv` and `salt` in `decrypt()`:** Throw `'Missing iv'` when `options.iv` is omitted and `'Missing salt'` for string passwords when `options.salt` is missing or empty, instead of generating random values and returning garbled plaintext.
- **Harden `pickStepOptions()` against `Object.prototype` pollution:** Include own `salt: undefined` and `iv: undefined` properties so `seal()` cannot inherit `salt`/`iv` from a polluted prototype.

### Bug Fixes

- **Cross-realm `Uint8Array` keys & input snapshotting:** Accept `Uint8Array` secrets, IVs, and data created in other JavaScript realms (via `%TypedArray%.prototype[Symbol.toStringTag]`), and snapshot `data` and `options.algorithm` before `await` in `encrypt()`/`decrypt()`.
- **Error prefix & Proxy compatibility:** Return `'Cannot find password: [invalid]'` for unknown non-`\w+` key IDs in `unseal()` (preserving `iron-session` 8 prefix matching without reflecting untrusted input), and avoid `Symbol.toStringTag` reads in `isArrayBuffer()` so `Proxy` key maps with string-only `get` traps work.

### Performance Improvements

- **Faster base64url decoding, `isWellFormedString()`, and `unseal()`:** Optimized base64url decoding (hoisted native options, >96-char native threshold, shared single-pass `tryDecodeBase64url` reused by `base64urlDecode()`), added a native `String.prototype.isWellFormed()` fast path in `isWellFormedString()`, and sliced `macBaseString` directly from `sealed` in `unseal()`.

### Types & Documentation

- **Wider `_Crypto` / `_SubtleCrypto` compatibility:** Dropped unused `verify` from `_SubtleCrypto` and widened `_Crypto.getRandomValues(array: U8): unknown` so non-generic `Uint8Array` provider wrappers compile cleanly again.
- **Documentation:** Documented that `Key.iv` is `undefined` at runtime for `'sha256'` unless explicitly provided, warned that `encrypt()`/`decrypt()` are unauthenticated primitives, noted pinning/overriding `webcrypto-core@1.8.1` for `@peculiar/webcrypto` v1 on Node.js 14, and noted that defense against a polluted `Object.prototype` is out of scope.

### Notes

- `timestampSkewSec: null` (not permitted by TypeScript types) is treated as unset (`60` seconds, matching `1.2.2`) rather than `0` as in `1.2.1`; pass numeric `0` explicitly for zero skew.

## [1.2.2](https://github.com/brc-dd/iron-webcrypto/compare/v1.2.1...v1.2.2) (2026-12-28)

### Security

- **Canonical MAC verification & local constant-time comparison:** Validate and decode the ticket HMAC strictly in canonical unpadded base64url (rejecting padding, whitespace, non-zero trailing bits, and non-32-byte tags before PBKDF2) and compare raw 32-byte digests in constant time via `subtle.sign` + a local XOR loop instead of delegating to `subtle.verify` (which is not constant-time in `@peculiar/webcrypto` 1.x).
- **Reject non-empty `hmacSalt` for raw integrity keys:** `unseal()` now rejects tickets with a non-empty `hmacSalt` when using a raw `Uint8Array` integrity key, closing a ticket malleability vector.
- **Prototype-chain & algorithm role hardening:** Freeze `algorithms`, use own-property checks (`hasOwn`) for password maps and algorithms, replace the plain-object base64 lookup table with a `Uint8Array`, and reject mismatched algorithm roles at runtime (e.g., `'sha256'` in encryption or AES ciphers in integrity).
- **Prevent static `iv`/`salt` reuse in `seal()`:** Whitelist only `{ algorithm, saltBits, iterations, minPasswordlength }` from `options.encryption` and `options.integrity` in `seal()` and `unseal()`, ignoring any stray `iv` or `salt` properties.
- **Expiration bypass fix:** Default omitted `timestampSkewSec` to `60` and `localtimeOffsetMsec` to `0`, and reject non-finite values instead of silently disabling expiration checks.
- **Sanitize and bound missing password IDs in errors:** In `unseal()`, reject non-`\w+` missing password IDs with `'Invalid password id'` and truncate valid missing IDs over 64 characters in `'Cannot find password: ...'`. In `seal()`, reject non-string `password.id`.
- **Strict UTF-8 decoding in `unseal()` & BOM preservation:** Reject invalid UTF-8 plaintext in `unseal()` (where `TextDecoder` `fatal` is supported) and pass `ignoreBOM: true` across decoders so leading `U+FEFF` is preserved in `decrypt()`/`bufferToString()` and not silently stripped before `JSON.parse` in `unseal()`.
- **Reject unpaired UTF-16 surrogates in `hmacWithPassword()`:** Throw `TypeError` on non-string or ill-formed UTF-16 `data` so distinct strings differing only in lone surrogates / `U+FFFD` cannot produce identical digests.
- **Buffer snapshotting & secret zeroing:** Synchronously copy `Uint8Array` passwords, `iv`, and `data` into fresh `ArrayBuffer`-backed views before any `await` (preventing TOCTOU mutation and enabling `SharedArrayBuffer`-backed inputs) and zero temporary raw key copies in `finally` blocks of `seal()`, `unseal()`, `decrypt()`, and `hmacWithPassword()`.
- **Direct `subtle.deriveKey` & least-privilege usages:** Derive PBKDF2 keys directly via `subtle.deriveKey` instead of `deriveBits` + `importKey` (avoiding raw derived key bytes in JS) and request minimal `KeyUsage` sets in `seal()` and `unseal()`.
- **Bound ticket splitting in `unseal()`:** Cap `sealed.split('*', 9)` and handle non-string inputs cleanly with `'Incorrect number of sealed components'`.

### Bug Fixes

- **`generateKey()` with `defaults.integrity`:** Infer HMAC mode automatically from `algorithm === 'sha256'` without requiring `hmac: true` (`options.hmac` is now deprecated and ignored).
- **Fractional `ttl` and `localtimeOffsetMsec`:** Floor timestamps in `seal()` (`Math.floor`) so fractional values no longer produce non-integer expirations rejected by `unseal()`, and reject non-finite or `>= 1e21` `ttl` values with `'Bad options: ttl'`.
- **`randomBits()` validation:** Reject `NaN`, `Infinity`, and non-numbers with `'Invalid random bits count'`.
- **`base64urlDecode()` validation:** Reject invalid `len % 4 === 1` inputs and misplaced or excess `=` padding instead of decoding them silently.
- **Stricter option and input validation:** Validate plain-object `options`/`encryption`/`integrity`, safe-integer `iterations` (`1`–`2^32 - 1`) and `minPasswordlength` (`>= 0`, defaulting to `0`), `Uint8Array` `iv`, string/`Uint8Array` `data`, and reject spoofed array-like passwords. Allow `{ secret: undefined, encryption, integrity }` to fall back to `encryption`/`integrity`.

### Performance Improvements

- **Parallel key derivation & shared PBKDF2 base key:** Derive encryption and integrity keys concurrently in `seal()` and reuse a single imported PBKDF2 base key across both steps in `seal()` and `unseal()` when sharing a string password.
- **Native ES2025 encoding fast paths & clean-room fallbacks:** Use `Uint8Array.prototype.toBase64`, `Uint8Array.fromBase64`, and `Uint8Array.prototype.toHex` when available, backed by lookup-table pure-JS fallbacks (replacing the `@smithy/util-base64`-derived implementation).
- **Cached lazy `TextEncoder`/`TextDecoder` instances** and single-step `subtle.deriveKey`.

### Packaging & Types

- **Improved TypeScript compatibility (`_Crypto` / `_SubtleCrypto`):** Reworked `_Crypto` and `_SubtleCrypto` with method syntax, generic key type `K`, structural algorithm params, and TS `< 5.7` / `5.7+` compatible `Uint8Array` types (fixing `strictFunctionTypes` errors with Node `webcrypto`, `globalThis.crypto`, and `@peculiar/webcrypto`; note `_SubtleCrypto` now expects `deriveKey` instead of `deriveBits`).
- **Package exports & licensing:** Added `"./package.json"` to `exports`, removed the unused `runkit` example file, and shipped `THIRD_PARTY_LICENSES.md` with the `@hapi/iron` BSD-3-Clause notice in both npm and JSR packages.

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
