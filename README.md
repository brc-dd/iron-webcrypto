# iron-webcrypto (v2)

[![version](https://npmx.dev/api/registry/badge/version/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![license](https://npmx.dev/api/registry/badge/license/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![install size](https://npmx.dev/api/registry/badge/size/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![monthly downloads](https://npmx.dev/api/registry/badge/downloads-month/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto)

WebCrypto-based implementation of `@hapi/iron` (`Fe26.2`). It seals JSON-like data using symmetric encryption, signs it for integrity, and returns a compact, URL-safe string that can later be unsealed with the same password.

> **Maintenance branch (`v2`):** For new projects, prefer `iron-webcrypto` v3 on the `main` branch (`Fe26.3` with AEAD, HKDF, `aad`, and `iron-webcrypto/legacy` for `Fe26.2` migration). This branch receives non-breaking security and bug fixes for existing v2 users.

Works anywhere `crypto.subtle` is available: Node.js 20+, Deno, Bun, Cloudflare Workers, etc. Requires TypeScript 5.7+ (if using `@types/node` 24 or older, which omits the global `CryptoKey` type, add `"dom"` to your `tsconfig.json` `lib` array).

- Stateless, tamper-evident tickets for session-like data
- Zero runtime dependencies; relies strictly on standard WebCrypto
- Compatible wire format and API with `@hapi/iron`
- ESM-only; typed TypeScript surface

## Installation

```sh
# npm / pnpm / yarn / bun
npm install iron-webcrypto@^2

# Deno
deno add npm:iron-webcrypto@^2
```

<details>
<summary>JSR package</summary>

```sh
npx jsr add @brc-dd/iron@^2
pnpm add jsr:@brc-dd/iron@^2
yarn add jsr:@brc-dd/iron@^2
deno add jsr:@brc-dd/iron@^2
bunx jsr add @brc-dd/iron@^2
```

```ts
import * as Iron from '@brc-dd/iron'
```

</details>

## Quick Start

```ts
import * as Iron from 'iron-webcrypto'

const password = 'a_long_random_secret_please_change_me'
const payload = { userId: 123, scope: ['user'] }

const sealed = await Iron.seal(payload, password, Iron.defaults)
// => 'Fe26.2**...'

// later or elsewhere
const unsealed = await Iron.unseal(sealed, password, Iron.defaults)
// => { userId: 123, scope: ['user'] }
```

- Store secrets in environment variables or a secrets manager; avoid hardcoding keys.
- Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## API

Reference: [jsDocs](https://www.jsdocs.io/package/iron-webcrypto/v/2.0.1) · [npmx](https://npmx.dev/package-docs/iron-webcrypto/v/2.0.1)\
Background: [@hapi/iron docs](https://hapi.dev/module/iron/)

- `defaults`: Frozen default `SealOptions` (AES-256-CBC + SHA-256, 256-bit salts, 1 PBKDF2 iteration, no TTL).
- `seal(object, password, options)`: Serializes, encrypts, and signs a value into an `Fe26.2` ticket string.
- `unseal(sealed, password, options)`: Verifies, decrypts, and parses a sealed `Fe26.2` ticket string (strict UTF-8 decoding).
- `encrypt(password, options, data)` / `decrypt(password, options, data)`: Low-level symmetric encryption helpers (`decrypt` requires `options.iv` and, for string passwords, `options.salt`; string `data` is UTF-8 encoded, and plaintext is decoded leniently with `U+FFFD` replacement).
- `hmacWithPassword(password, options, data)`: Produces an unpadded base64url HMAC digest and salt.
- `generateKey(password, options)`: Derives (for string passwords, returning `salt`) or imports (for raw `Uint8Array` keys) a `CryptoKey`, plus `iv` for encryption algorithms.

### Options

`SealOptions` has two parts, `encryption` and `integrity`, each with:

- `algorithm`: Encryption is `'aes-256-cbc'` (default) or `'aes-128-ctr'`; integrity is `'sha256'`.
- `saltBits`: Length of the randomly generated PBKDF2 salt in bits (default `256`).
- `iterations`: PBKDF2 iterations for string passwords (default `1`).
- `minPasswordlength`: Minimum string password length in UTF-16 code units (default `32`).

Additional seal options:

- `ttl`: Expiration in milliseconds (`0` disables expiry; default `0`).
- `timestampSkewSec`: Allowed clock skew in seconds when validating expiry (default `60`).
- `localtimeOffsetMsec`: Adjust local clock in milliseconds when sealing/unsealing (default `0`).
- `encode` / `decode`: Custom serializers (defaults to lossless JSON stringify and `JSON.parse`).

### Password Shapes

- Simple (`Password`): `string` or `Uint8Array`.
- Object with optional ID (for `seal`): `password.Secret` (`{ id?, secret }`) or `password.Specific` (`{ id?, encryption, integrity }`).
- Key-ID map (for `unseal`, `password.Hash`): `{ [id]: Password | password.Secret | password.Specific }` (key `'default'` handles tickets without an ID).

> **Important:** `unseal()` treats every plain object as a `{ [id]: password }` map. Never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()` — wrap it in a map such as `{ [key.id]: key }`.

## Advanced Usage

### Custom Serialization

Swap the default lossless JSON serializer for permissive `JSON.stringify` or another string-based serializer. Because `Fe26.2` encodes and decodes payloads as UTF-8 text, `encode` must return a `string`; wrap binary formats such as MessagePack or CBOR in a reversible text encoding like base64url:

```ts
import * as Iron from 'iron-webcrypto'

const options: Iron.SealOptions = {
  ...Iron.defaults,
  encode: JSON.stringify,
  decode: JSON.parse,
}

const sealed = await Iron.seal(payload, password, options)
const unsealed = await Iron.unseal(sealed, password, options)
```

For binary codecs, encode bytes to base64 and decode them back:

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

Manage evolving data formats and encryption parameters by embedding version prefixes in the sealed ticket:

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
  const sealed = await Iron.seal(payload, password, options.v2)
  return `v2.${sealed}`
}

async function unseal(sealed: string): Promise<unknown> {
  if (sealed.startsWith('v2.'))
    return Iron.unseal(sealed.slice(3), password, options.v2)
  if (sealed.startsWith('v1.'))
    return Iron.unseal(sealed.slice(3), password, options.v1)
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

- v2 uses the global `crypto` implementation by default, removing the leading `crypto` parameter:

  ```diff
  - const sealed = await Iron.seal(crypto, payload, password, Iron.defaults)
  + const sealed = await Iron.seal(payload, password, Iron.defaults)

  - const unsealed = await Iron.unseal(crypto, sealed, password, Iron.defaults)
  + const unsealed = await Iron.unseal(sealed, password, Iron.defaults)
  ```

- The package is ESM-only.
- The default encoder uses lossless JSON serialization and rejects circular references, non-plain objects, symbol or non-enumerable properties, sparse arrays, arrays with a `toJSON` property, `undefined` array elements, non-finite numbers, and non-JSON types (`BigInt`, `Map`, `Set`, `Date`, `RegExp`, etc.). `undefined` object properties are omitted, `-0` serializes as `0`, `JSON.rawJSON()` values are emitted verbatim, and `Array` subclasses or arrays with extra properties (without `toJSON`) serialize their elements as plain JSON arrays. Because serialization is recursive, payloads nested thousands of levels deep can hit the runtime call-stack limit. Pass `{ ...Iron.defaults, encode: JSON.stringify }` to restore permissive serialization.

## Security Considerations

- **High-entropy secrets:** `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings (e.g., `openssl rand -base64 32`). Because `Fe26.2` runs `integrity.iterations` of PBKDF2 before verifying the HMAC, high `integrity.iterations` increases CPU cost per forged ticket—prefer high-entropy secrets with low `iterations`, or rate-limit untrusted requests.
- **Bound untrusted ticket length:** `Fe26.2` has no built-in `maxLength`. Reject oversized input strings before calling `unseal()`.
- **Raw `Uint8Array` keys with `aes-128-ctr`:** Always use a 16-byte encryption `Uint8Array` (separate from a 32-byte integrity `Uint8Array`) when using `aes-128-ctr` with raw keys. WebCrypto infers AES key size from byte length, so a 32-byte `Uint8Array` silently uses AES-256-CTR (incompatible with `@hapi/iron` and `iron-webcrypto` v3).
- **Unauthenticated low-level helpers:** `encrypt()` and `decrypt()` provide confidentiality only (no MAC and no padding-oracle protection). Always verify an HMAC over IV and ciphertext before calling `decrypt()` on untrusted input, or use `seal()` / `unseal()`.
- **Prototype pollution:** `JSON.parse` keeps `__proto__` as an own property. Pass a custom `decode` (such as `@hapi/bourne`) if you deep-merge unsealed values. Defense against a pre-existing polluted `Object.prototype` in host code is out of scope.
- **Replay and revocation:** Tickets are stateless bearer tokens until expiration. Track revoked ticket hashes or token IDs on the server if you need immediate revocation.

## Development

```sh
pnpm check            # format:check + lint (with type-check) + test
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm build            # bundle ESM + .d.ts into dist/ and run publint
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for full contributor details.

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
