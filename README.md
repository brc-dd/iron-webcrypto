# iron-webcrypto (v1)

[![version](https://npmx.dev/api/registry/badge/version/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![license](https://npmx.dev/api/registry/badge/license/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![install size](https://npmx.dev/api/registry/badge/size/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![monthly downloads](https://npmx.dev/api/registry/badge/downloads-month/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto)

Encrypt and authenticate stateless JSON data into compact, URL-safe `Fe26.2` tickets using WebCrypto.

`iron-webcrypto` v1 is a WebCrypto-based replacement for [`@hapi/iron`](https://github.com/hapijs/iron) (`Fe26.2`) built strictly on standard WebCrypto and `Uint8Array` APIs with zero runtime dependencies. Unlike v2 and v3, every function takes the WebCrypto implementation as its first argument.

```ts
import * as Iron from 'iron-webcrypto'

const password = process.env.SESSION_SECRET! // at least 32 high-entropy characters

const ticket = await Iron.seal(crypto, { user: 42 }, password, Iron.defaults)
// 'Fe26.2**...'

const value = await Iron.unseal(crypto, ticket, password, Iron.defaults)
// { user: 42 }
```

> **Maintenance branch (`v1`):** For new projects, prefer `iron-webcrypto` v3 on the `main` branch (`Fe26.3` with AEAD, HKDF, `aad`, and `iron-webcrypto/legacy` for `Fe26.2` migration). This branch receives non-breaking security and bug fixes for existing v1 users.

## Installation

`iron-webcrypto` v1 is a dual ESM/CommonJS package with zero dependencies.

```sh
# npm / pnpm / yarn / bun
npm install iron-webcrypto@^1

# Deno
deno add npm:iron-webcrypto@^1

# JSR
npx jsr add @brc-dd/iron@^1
```

When installed from JSR, import from `@brc-dd/iron`.

<details>
<summary>Deno v1 HTTPS imports</summary>

`deno.land/x/iron` is read-only; install updates from npm, JSR, or GitHub raw URLs:

```ts
import * as Iron from 'https://raw.githubusercontent.com/brc-dd/iron-webcrypto/v1.2.3/mod.ts'
```

</details>

- **Runtimes:** Node.js 14+, Deno v1/v2, Bun, and edge runtimes.
- **TypeScript:** Supports TypeScript 5.6+.
- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## Usage

Full API documentation is generated from the TypeScript types and doc comments on [jsDocs](https://www.jsdocs.io/package/iron-webcrypto/v/1.2.3), [npmx](https://npmx.dev/package-docs/iron-webcrypto/v/1.2.3), and [JSR](https://jsr.io/@brc-dd/iron@1/doc). Background: [`@hapi/iron` docs](https://hapi.dev/module/iron/).

### WebCrypto Provider

Pass a WebCrypto implementation as the first argument to every function:

- `globalThis.crypto` on Node.js 19+, Deno, Bun, and edge runtimes.
- `require('crypto').webcrypto` on Node.js 15–18.
- [`@peculiar/webcrypto`](https://github.com/PeculiarVentures/webcrypto) v1 on Node.js 14 (pin or override `webcrypto-core@1.8.1`, as `webcrypto-core@1.9.x` uses syntax unsupported on Node.js 14), or [`uncrypto`](https://github.com/unjs/uncrypto).

### API

- `defaults`: Default `SealOptions` (AES-256-CBC + SHA-256, 256-bit salts, 1 PBKDF2 iteration, no TTL, 60 s clock skew).
- `seal(crypto, object, password, options)`: Serializes (`JSON.stringify`), encrypts, and signs a value into an `Fe26.2` ticket string.
- `unseal(crypto, sealed, password, options)`: Verifies, decrypts, and parses an `Fe26.2` ticket string (strict UTF-8 decoding; empty plaintext returns `null`).
- `encrypt(crypto, password, options, data)` / `decrypt(crypto, password, options, data)`: Low-level symmetric encryption helpers (`decrypt` requires `options.iv` and, for string passwords, `options.salt`; plaintext is decoded leniently with `U+FFFD` replacement).
- `hmacWithPassword(crypto, password, options, data)`: Produces an unpadded base64url HMAC digest and salt.
- `generateKey(crypto, password, options)`: Derives (for string passwords, returning `salt`) or imports (for raw `Uint8Array` keys) a `CryptoKey`, plus `iv` for encryption algorithms.
- `clone(options)`, `randomBits(crypto, bits)`, `algorithms`, `macFormatVersion`, `macPrefix`: Configuration and helper exports.
- `stringToBuffer`, `bufferToString`, `base64urlEncode`, `base64urlDecode`: Encoding utilities.

### Options

`SealOptions` has `encryption` and `integrity` sections, each with:

- `algorithm`: Encryption is `'aes-256-cbc'` (default) or `'aes-128-ctr'`; integrity is `'sha256'`.
- `saltBits`: Random PBKDF2 salt length in bits (default `256`).
- `iterations`: PBKDF2 iterations for string passwords (default `1`).
- `minPasswordlength`: Minimum string password length in UTF-16 code units (default `32`).

Top-level options:

- `ttl`: Ticket lifetime in milliseconds (`0` disables expiration; default `0`).
- `timestampSkewSec`: Allowed clock skew in seconds when validating expirations (default `60`).
- `localtimeOffsetMsec`: Local clock offset in milliseconds (default `0`).

### Password Shapes

- **Single (`Password`):** `string` or `Uint8Array`.
- **With optional ID (for `seal`):** `password.Secret` (`{ id?, secret }`) or `password.Specific` (`{ id?, encryption, integrity }`).
- **Key-ID map (for `unseal`, `password.Hash`):** `{ [id]: Password | password.Secret | password.Specific }` (key `'default'` handles tickets without an ID).

> **Important:** `unseal()` treats every plain object as a `{ [id]: password }` map. Never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()` — wrap it in a map such as `{ [key.id]: key }`.

## Security Considerations

- **High-entropy secrets:** `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings (e.g. `openssl rand -base64 32`). Because `Fe26.2` runs `integrity.iterations` of PBKDF2 before verifying the HMAC, high `integrity.iterations` increases CPU cost per forged ticket — prefer high-entropy secrets with low `iterations`, or rate-limit untrusted requests.
- **Bound untrusted ticket length:** `Fe26.2` has no built-in `maxLength`. Reject oversized input strings before calling `unseal()`.
- **Raw `Uint8Array` keys with `aes-128-ctr`:** Always use a 16-byte encryption `Uint8Array` (separate from a 32-byte integrity `Uint8Array`) when using `aes-128-ctr` with raw keys. WebCrypto infers AES key size from byte length, so a 32-byte `Uint8Array` silently uses AES-256-CTR (incompatible with `@hapi/iron` and `iron-webcrypto` v3).
- **Unauthenticated low-level helpers:** `encrypt()` and `decrypt()` provide confidentiality only (no MAC and no padding-oracle protection). Always verify an HMAC over IV and ciphertext before calling `decrypt()` on untrusted input, or use `seal()` / `unseal()`.
- **Prototype pollution:** `JSON.parse` keeps `__proto__` as an own property. Validate or strip `__proto__` before deep-merging unsealed values. Defense against a pre-existing polluted `Object.prototype` in host code is out of scope.
- **`base64urlDecode` is non-canonical:** The exported `base64urlDecode` helper accepts optional `=` padding and ignores unused trailing bits, so different encoded strings can decode to the same bytes. Do not key caches or revocation lists on the encoded text when acting on the decoded bytes.
- **Replay and revocation:** Tickets are stateless bearer tokens until expiration. Track revoked ticket hashes or token IDs on the server if you need immediate revocation.

## Further Reading

- [CONTRIBUTING.md](CONTRIBUTING.md): Codebase layout, testing commands, and contributor guidelines.
- [CHANGELOG.md](CHANGELOG.md): Release history.

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
