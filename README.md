# iron-webcrypto (v2)

[![version](https://npmx.dev/api/registry/badge/version/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![license](https://npmx.dev/api/registry/badge/license/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![install size](https://npmx.dev/api/registry/badge/size/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![monthly downloads](https://npmx.dev/api/registry/badge/downloads-month/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto)

Encrypt and authenticate stateless JSON-like data into compact, URL-safe `Fe26.2` tickets using WebCrypto.

`iron-webcrypto` v2 is a WebCrypto-based implementation of [`@hapi/iron`](https://github.com/hapijs/iron) (`Fe26.2`). It seals values with symmetric encryption and HMAC integrity using the global WebCrypto API with zero runtime dependencies, returning compact URL-safe strings that can later be unsealed with the same password.

```ts
import * as Iron from 'iron-webcrypto'

const password = process.env.SESSION_SECRET! // at least 32 high-entropy characters

const ticket = await Iron.seal({ user: 42 }, password, Iron.defaults)
// 'Fe26.2**...'

const value = await Iron.unseal(ticket, password, Iron.defaults)
// { user: 42 }
```

> **Maintenance branch (`v2`):** For new projects, prefer `iron-webcrypto` v3 on the `main` branch (`Fe26.3` with AEAD, HKDF, `aad`, and `iron-webcrypto/legacy` for `Fe26.2` migration). This branch receives non-breaking security and bug fixes for existing v2 users.

## Installation

`iron-webcrypto` v2 is an ESM-only package with zero dependencies.

```sh
# npm / pnpm / yarn / bun
npm install iron-webcrypto@^2

# Deno
deno add npm:iron-webcrypto@^2

# JSR
npx jsr add @brc-dd/iron@^2
```

When installed from JSR, import from `@brc-dd/iron`.

- **Runtimes:** Node.js 20+, Deno, Bun, Cloudflare Workers, and any runtime providing `globalThis.crypto.subtle`.
- **TypeScript:** Requires TypeScript 5.7+. If you use `@types/node` 24 or older (which omits the global `CryptoKey` type), add `"dom"` to your `tsconfig.json` `lib` array.
- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## Usage

Full API documentation is generated from the TypeScript types and doc comments on [jsDocs](https://www.jsdocs.io/package/iron-webcrypto/v/2.0.2), [npmx](https://npmx.dev/package-docs/iron-webcrypto/v/2.0.2), and [JSR](https://jsr.io/@brc-dd/iron@2/doc). Background: [`@hapi/iron` docs](https://hapi.dev/module/iron/).

### API

- `defaults`: Deeply frozen default `SealOptions` (AES-256-CBC + SHA-256, 256-bit salts, 1 PBKDF2 iteration, no TTL, 60 s clock skew).
- `seal(object, password, options)`: Serializes, encrypts, and signs a value into an `Fe26.2` ticket string.
- `unseal(sealed, password, options)`: Verifies, decrypts, and parses an `Fe26.2` ticket string (strict UTF-8 decoding).
- `encrypt(password, options, data)` / `decrypt(password, options, data)`: Low-level symmetric encryption helpers (`decrypt` requires `options.iv` and, for string passwords, `options.salt`; string `data` is UTF-8 encoded, and plaintext is decoded leniently with `U+FFFD` replacement).
- `hmacWithPassword(password, options, data)`: Produces an unpadded base64url HMAC digest and salt.
- `generateKey(password, options)`: Derives (for string passwords, returning `salt`) or imports (for raw `Uint8Array` keys) a `CryptoKey`, plus `iv` for encryption algorithms.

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
- `encode` / `decode`: Custom serializers (defaults to lossless JSON stringify and `JSON.parse`).

### Password Shapes

- **Single (`Password`):** `string` or `Uint8Array`.
- **With optional ID (for `seal`):** `password.Secret` (`{ id?, secret }`) or `password.Specific` (`{ id?, encryption, integrity }`).
- **Key-ID map (for `unseal`, `password.Hash`):** `{ [id]: Password | password.Secret | password.Specific }` (key `'default'` handles tickets without an ID).

> **Important:** `unseal()` treats every plain object as a `{ [id]: password }` map. Never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()` — wrap it in a map such as `{ [key.id]: key }`.

### Custom Serialization

Swap the default lossless JSON serializer for permissive `JSON.stringify` or another string-based serializer. Because `Fe26.2` encodes and decodes payloads as UTF-8 text, `encode` must return a `string`; wrap binary formats such as MessagePack or CBOR in a reversible text encoding like base64url:

```ts
import * as Iron from 'iron-webcrypto'

const options: Iron.SealOptions = {
  ...Iron.defaults,
  encode: JSON.stringify,
  decode: JSON.parse,
}

const ticket = await Iron.seal(payload, password, options)
const value = await Iron.unseal(ticket, password, options)
```

For binary codecs, encode bytes to base64url and decode them back:

```ts
import { decode, encode } from '@msgpack/msgpack'
import * as Iron from 'iron-webcrypto'

const options: Iron.SealOptions = {
  ...Iron.defaults,
  encode: (data) => Buffer.from(encode(data)).toString('base64url'),
  decode: (text) => decode(Buffer.from(text, 'base64url')),
}
```

### App-Level Versioning

Manage evolving data formats and encryption parameters by embedding version prefixes in the ticket:

```ts
import * as Iron from 'iron-webcrypto'

const options = {
  v1: Iron.defaults,
  v2: {
    ...Iron.defaults,
    encryption: {
      ...Iron.defaults.encryption,
      algorithm: 'aes-128-ctr',
      saltBits: 128,
      iterations: 1000,
    },
    integrity: { ...Iron.defaults.integrity, iterations: 1000 },
  },
} as const

async function seal(payload: unknown): Promise<string> {
  const ticket = await Iron.seal(payload, password, options.v2)
  return `v2.${ticket}`
}

async function unseal(ticket: string): Promise<unknown> {
  if (ticket.startsWith('v2.'))
    return Iron.unseal(ticket.slice(3), password, options.v2)
  if (ticket.startsWith('v1.'))
    return Iron.unseal(ticket.slice(3), password, options.v1)
  throw new Error('Unknown version')
}
```

## Migration

### From `@hapi/iron`

```diff
- import * as Iron from '@hapi/iron'
+ import * as Iron from 'iron-webcrypto'
```

### From `iron-webcrypto` v1 to v2

- v2 uses `globalThis.crypto` directly, removing the leading `crypto` parameter:

  ```diff
  - const ticket = await Iron.seal(crypto, payload, password, Iron.defaults)
  + const ticket = await Iron.seal(payload, password, Iron.defaults)

  - const value = await Iron.unseal(crypto, ticket, password, Iron.defaults)
  + const value = await Iron.unseal(ticket, password, Iron.defaults)
  ```

- The package is ESM-only.
- The default encoder uses lossless JSON serialization and rejects circular references, non-plain objects, symbol or non-enumerable properties, sparse arrays, arrays with a `toJSON` property, `undefined` array elements, non-finite numbers, and non-JSON types (`BigInt`, `Map`, `Set`, `Date`, `RegExp`, etc.). `undefined` object properties are omitted, `-0` serializes as `0`, `JSON.rawJSON()` values are emitted verbatim, and `Array` subclasses or arrays with extra properties (without `toJSON`) serialize their elements as plain JSON arrays. Because serialization is recursive, payloads nested thousands of levels deep can hit the runtime call-stack limit. Pass `{ ...Iron.defaults, encode: JSON.stringify }` to restore permissive serialization.

## Security Considerations

- **High-entropy secrets:** `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings (e.g. `openssl rand -base64 32`). Because `Fe26.2` runs `integrity.iterations` of PBKDF2 before verifying the HMAC, high `integrity.iterations` increases CPU cost per forged ticket — prefer high-entropy secrets with low `iterations`, or rate-limit untrusted requests.
- **Bound untrusted ticket length:** `Fe26.2` has no built-in `maxLength`. Reject oversized input strings before calling `unseal()`.
- **Raw `Uint8Array` keys with `aes-128-ctr`:** Always use a 16-byte encryption `Uint8Array` (separate from a 32-byte integrity `Uint8Array`) when using `aes-128-ctr` with raw keys. WebCrypto infers AES key size from byte length, so a 32-byte `Uint8Array` silently uses AES-256-CTR (incompatible with `@hapi/iron` and `iron-webcrypto` v3).
- **Unauthenticated low-level helpers:** `encrypt()` and `decrypt()` provide confidentiality only (no MAC and no padding-oracle protection). Always verify an HMAC over IV and ciphertext before calling `decrypt()` on untrusted input, or use `seal()` / `unseal()`.
- **Prototype pollution:** `JSON.parse` keeps `__proto__` as an own property. Pass a custom `decode` (such as `@hapi/bourne`) if you deep-merge unsealed values. Defense against a pre-existing polluted `Object.prototype` in host code is out of scope.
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
