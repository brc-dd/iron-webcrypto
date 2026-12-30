# Changelog

## [3.0.2](https://github.com/brc-dd/iron-webcrypto/compare/v3.0.1...v3.0.2) (2026-12-30)

> Upgrading from `1.2.1` or `2.0.0`? See the [Upgrade Guide (#61)](https://github.com/brc-dd/iron-webcrypto/issues/61) for a complete breakdown of changes, benchmarks, and migration steps.

### Documentation & Internal

- **Documentation & JSDoc:** Reorganized and aligned `README.md`, `CONTRIBUTING.md`, and public JSDoc across `main`, `v2`, and `v1` (adding error-code troubleshooting, structured `iron-webcrypto/legacy` option/error tables, and updated migration tables).
- **Internal cleanup:** Aligned internal module boundaries and helpers across `src/` with no runtime or API changes.

## [3.0.1](https://github.com/brc-dd/iron-webcrypto/compare/v3.0.0...v3.0.1) (2026-12-29)

### Bug Fixes

- **Cross-realm plain objects, arrays, and `Uint8Array` keys:** Accept plain objects, plain arrays, and `Uint8Array` values created in other JavaScript realms (e.g., Next.js edge routes, `node:vm`, Jest ESM) across both `Fe26.3` and `iron-webcrypto/legacy`, while continuing to reject non-plain objects, array subclasses, and forged null-prototype classes.
- **`JSON.rawJSON()` support & lone-surrogate rejection:** Emit well-formed `JSON.rawJSON()` values verbatim in the strict `json` codec instead of serializing them as `{ rawJSON }` objects, and reject ill-formed UTF-16 lone surrogates in `JSON.rawJSON()` and legacy custom `encode` outputs with `IronError('ENCODE')`.
- **KMAC compatibility on Node.js 24.8–24.14:** Pass both `outputLength` and `length` in KMAC parameters so `kmac128`/`kmac256` work on Node.js 24.8+ (not just 24.15+).
- **Proxy compatibility:** Avoid reading `Symbol.toStringTag` in `isArrayBuffer()` so `Proxy` objects with string-only `get` traps work as `createSealer` options and legacy key maps, and handle proxied arrays whose `ownKeys` trap returns `'length'` in a non-trailing position.
- **Legacy unknown key ID sanitization:** Sanitize unknown non-`\w+` key IDs to `[invalid]` and truncate long IDs to 64 characters in `iron-webcrypto/legacy` `'Cannot find password: ...'` errors.
- **WebCrypto validation:** Tighten `assertWebCrypto()` to check `typeof ... === 'function'` and widen `decodeUtf8()` to accept `Uint8Array | ArrayBuffer`.

### Performance Improvements

- **Faster strict JSON serialization:** Optimized `stringifyStrict` with regex escape fast paths, `Object.getOwnPropertyNames`/`Symbols` checks, and lazy ancestor stack allocation.
- **Faster base64url decoding & hoisted native options:** Replaced negated character-class regex scans with disallowed-character checks, hoisted `Uint8Array` base64url option objects, and introduced a fast single-pass `tryDecodeBase64url` with a native threshold above 96 characters.
- **Faster `Fe26.3` hot paths:** Single-pass `indexOf('*')` header parsing and `decodeCanonicalBase64url` in `unseal()`, early short-body length rejection before hashing/HKDF, concurrent `probeSuite` startup probing via `Promise.allSettled`, direct big-endian byte framing instead of `DataView`, lazy error formatting, and direct `ticket.slice()` for legacy `macBaseString`.

### Types & Documentation

- **TypeScript fixes:** Typed `IronError` constructor options as `{ cause?: unknown }` (compiling against `lib: ["es2020", "dom"]` without `skipLibCheck`), narrowed `json.encode()` return type to `Uint8Array<ArrayBuffer>`, removed `| undefined` from legacy `password.Hash`, and widened legacy `unseal()`'s key-map parameter to accept maps containing optional `undefined` entries.
- **Documentation:** Updated `README.md` (TypeScript `5.8+` for CommonJS `require()`, `exports`-aware `moduleResolution`, Node.js `24.8+` full support, hardened key-rotation and Step 2 migration examples covering `localtimeOffsetMsec`, `try/catch` re-sealing, `ttl: 0` retirement cutoffs, and size guidance, plus recursive nesting-depth note) and `SECURITY.md` (cross-realm support and legacy ID redaction).

## [3.0.0](https://github.com/brc-dd/iron-webcrypto/compare/v2.0.0...v3.0.0) (2026-12-28)

### ⚠ BREAKING CHANGES

- The default `iron-webcrypto` entry now implements the `Fe26.3` protocol via `createSealer`. Move existing `Fe26.2` imports (`seal`, `unseal`, `defaults`) to `iron-webcrypto/legacy`; low-level helpers (`encrypt`, `decrypt`, `generateKey`, `hmacWithPassword`, `clone`, `randomBits`, `algorithms`, `macPrefix`, `macFormatVersion`) and their types (`Key`, `Algorithms`, `GenerateKeyOptions`, `HmacResult`, `HMacResult`, `_Algorithm`) have been removed. See the [migration guide](https://github.com/brc-dd/iron-webcrypto/blob/v3.0.0/README.md#migration) for details. ([#19](https://github.com/brc-dd/iron-webcrypto/issues/19)) ([f5649e4](https://github.com/brc-dd/iron-webcrypto/commit/f5649e41237d5b6f092e4b9243e59b57a6ede33b))

### Features

- implement `Fe26.3` protocol and v3 API (`createSealer`, AEAD and EtM suites, HKDF/PBKDF2/Argon2 KDFs, `aad`, key rotation, `IronError`, and `iron-webcrypto/legacy`) ([#19](https://github.com/brc-dd/iron-webcrypto/issues/19)) ([f5649e4](https://github.com/brc-dd/iron-webcrypto/commit/f5649e41237d5b6f092e4b9243e59b57a6ede33b))

### Bug Fixes

- reject non-UTF-8 plaintext on legacy `unseal` ([ce804d1](https://github.com/brc-dd/iron-webcrypto/commit/ce804d1ae2870189f1774259aa39674433e1dd9a))

### Performance Improvements

- derive legacy encryption and integrity keys in parallel and share the PBKDF2 base key ([d87edf1](https://github.com/brc-dd/iron-webcrypto/commit/d87edf1faa2f57d73b8e7046de2815f02a761f84))
- avoid per-key descriptor checks in JSON validation ([3e1e6f4](https://github.com/brc-dd/iron-webcrypto/commit/3e1e6f42e7802184a13ececcacb519ea1b6d0bb9))

## [2.0.0](https://github.com/brc-dd/iron-webcrypto/compare/v1.2.1...v2.0.0) (2025-11-25)

### ⚠ BREAKING CHANGES

- Refer [migration guide](https://github.com/brc-dd/iron-webcrypto/blob/v2.0.0/README.md#from-iron-webcrypto-v1-to-v2) for details.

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
