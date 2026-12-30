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

- **Runtimes:** Node.js 20+, Deno, Bun, Cloudflare Workers, and any runtime providing `globalThis.crypto.subtle` and ES2024 `String.prototype.isWellFormed`.
- **TypeScript:** Requires TypeScript 5.7+. If you use `@types/node` 24 or older (which omits the global `CryptoKey` type), add `"dom"` to your `tsconfig.json` `lib` array.
- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## Usage

Full API documentation is generated from the TypeScript types and doc comments on [jsDocs](https://www.jsdocs.io/package/iron-webcrypto/v/2.0.2), [npmx](https://npmx.dev/package-docs/iron-webcrypto/v/2.0.2), and [JSR](https://jsr.io/@brc-dd/iron@2/doc). Background: [`@hapi/iron` docs](https://hapi.dev/module/iron/).

### Seal and Unseal

`seal` takes a value, a password, and options; `unseal` takes the ticket with the same password and options (an `Fe26.2` ticket does not record its cipher or iteration settings). `defaults` is deeply frozen, so spread it to customize options:

```ts
const options = { ...Iron.defaults, ttl: 60 * 60 * 1000 } // 1 hour

const ticket = await Iron.seal({ user: 42 }, password, options)
const value = await Iron.unseal(ticket, password, options)
```

Without a `ttl` (or with `ttl: 0`), tickets never expire. `unseal` returns `Promise<unknown>` — always validate the returned value before using it, especially across releases where older tickets may still be active.

### Passwords

String passwords must be at least 32 characters (`minPasswordlength`). Because `defaults` uses 1 PBKDF2 iteration, string passwords must be high-entropy random strings (for example, `openssl rand -base64 32`). You can also pass a raw `Uint8Array` key buffer (bypassing PBKDF2): 32 bytes for `aes-256-cbc`, 16 bytes for `aes-128-ctr`, and at least 32 bytes for integrity.

For password rotation, pass `{ id, secret }` (or `{ id, encryption, integrity }` for separate per-step keys) to `seal`, and pass a key-ID map to `unseal` where `'default'` handles tickets without an ID:

```ts
const ticket = await Iron.seal(
  { user: 42 },
  { id: 'k2', secret: newPassword },
  Iron.defaults,
)

const passwords = { default: oldPassword, k2: newPassword }
const value = await Iron.unseal(ticket, passwords, Iron.defaults)
```

Key IDs may only contain ASCII letters, digits, and `_` (`\w`).

| Type | Shape |
| --- | --- |
| `Password` | `string \| Uint8Array` |
| `password.Secret` | `{ id?, secret }` — single password with optional key ID (for `seal`). |
| `password.Specific` | `{ id?, encryption, integrity }` — per-step passwords with optional key ID (for `seal`). |
| `password.Hash` | `{ [id]: Password \| password.Secret \| password.Specific }` — key-ID map (for `unseal`). |

> **Important:** `unseal` treats every plain object as a `{ [id]: password }` map. Never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal` — doing so rejects legitimate tickets, and if the `id` string has at least `minPasswordlength` characters, `unseal` will accept a ticket forged using that ID string as the password. Wrap the object in a map such as `{ [key.id]: key }` (or `{ default: key }` for ID-less tickets).

In a password map, `undefined`, `null`, empty strings, and inherited properties are treated as missing (`Cannot find password`). Passing a non-map `Password` applies it to every ticket regardless of key ID.

### Options

`SealOptions` has `encryption` and `integrity` step objects, each with:

| Option | Default | Description |
| --- | --- | --- |
| `algorithm` | `'aes-256-cbc'` / `'sha256'` | Encryption: `'aes-256-cbc'` or `'aes-128-ctr'`; integrity: `'sha256'`. |
| `saltBits` | `256` | Random PBKDF2 salt length in bits (for string passwords). |
| `iterations` | `1` | PBKDF2 iterations (for string passwords). |
| `minPasswordlength` | `32` | Minimum string password length in UTF-16 code units. |

Top-level options:

| Option | Default | Description |
| --- | --- | --- |
| `ttl` | `0` | Ticket lifetime in milliseconds (`0` disables expiration). |
| `timestampSkewSec` | `60` | Allowed clock skew past expiration, in seconds. |
| `localtimeOffsetMsec` | `0` | Local clock offset in milliseconds. |
| `encode`, `decode` | — | Custom string serializer/deserializer replacing lossless JSON and `JSON.parse`. |

To customize a nested step option, spread both `Iron.defaults` and the step:

```ts
const options = {
  ...Iron.defaults,
  encryption: { ...Iron.defaults.encryption, iterations: 10_000 },
}
```

### Custom Serialization

Without `encode`, `seal` uses lossless JSON and rejects values that do not round-trip cleanly (such as `Date`, `Map`, or `NaN`) with `Data is not JSON serializable` (see [From `iron-webcrypto` v1 to v2](#from-iron-webcrypto-v1-to-v2) for the full rules).

Swap `encode` and `decode` for permissive `JSON.stringify` or another string-based serializer. Because `Fe26.2` encodes and decodes payloads as UTF-8 text, `encode` must return a `string`:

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

Errors thrown by a custom `encode` or `decode` propagate directly (note that `JSON.parse`'s `SyntaxError` may quote payload fragments). For binary formats such as MessagePack or CBOR, wrap the bytes in a reversible text encoding like base64url:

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

Manage evolving data formats and encryption parameters by prefixing tickets with an application version:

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

### Low-Level Helpers

Most callers only need `seal` and `unseal`. These additional `@hapi/iron` exports are available when needed:

| Export | Description |
| --- | --- |
| `generateKey(password, options)` | Derives a `CryptoKey` (and `salt`) from a string password, or imports a raw `Uint8Array` key, plus `iv` for encryption algorithms. |
| `encrypt(password, options, data)` | Encrypts a UTF-8 string or `Uint8Array` without authentication. |
| `decrypt(password, options, data)` | Decrypts without authentication and returns a string (requires `options.iv` and, for string passwords, `options.salt`; invalid UTF-8 bytes decode as `U+FFFD`). |
| `hmacWithPassword(password, options, data)` | Produces an unpadded base64url HMAC digest and salt over a string. |
| `algorithms` | Key size, IV size, and WebCrypto algorithm metadata. |
| `macPrefix`, `macFormatVersion` | `'Fe26.2'` and `'2'`. |

### Errors

Failures reject with an `Error` matching `@hapi/iron` messages. `unseal` validates incoming tickets in the following order:

| Message | Condition |
| --- | --- |
| `Incorrect number of sealed components` | Input is not a string with 8 `*`-separated fields. |
| `Wrong mac prefix` | First field is not `Fe26.2`. |
| `Invalid expiration` | Expiration contains non-digits or has a leading zero. |
| `Expired seal` | Expiration plus `timestampSkewSec` has passed (checked before HMAC). |
| `Cannot find password: <id>` | Password map has no entry for `<id>` (`default` for ID-less tickets; non-`\w` IDs show as `[invalid]`, and IDs over 64 chars are truncated with `...`). |
| `Bad hmac value` | Ticket was modified or the integrity password/options differ. |
| `Failed parsing sealed object JSON` | Payload is not valid JSON under the default decoder (parser details are omitted so payload bytes never leak). |

If the HMAC verifies but encryption keys or options differ, `aes-256-cbc` typically rejects with a WebCrypto `OperationError`, while `aes-128-ctr` decrypts to invalid UTF-8 and rejects with a `TextDecoder` `TypeError`.

Return the same unauthenticated response to clients regardless of the failure message, and never log raw tickets.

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
- The default encoder uses lossless JSON serialization and rejects circular references, non-plain objects (`Map`, `Set`, `Date`, `RegExp`, class instances), symbol or non-enumerable properties, sparse arrays, arrays with a `toJSON` property, `undefined` array elements, non-finite numbers, `BigInt`, functions, and top-level `undefined` with `Data is not JSON serializable`. `undefined` object properties are omitted, `-0` serializes as `0`, `JSON.rawJSON()` values are emitted verbatim, and `Array` subclasses or arrays with extra properties (without `toJSON`) serialize their elements as plain JSON arrays. Because serialization is recursive, payloads nested thousands of levels deep can hit the runtime call-stack limit and reject with the same message. Pass `{ ...Iron.defaults, encode: JSON.stringify }` to restore permissive serialization.

## Security Considerations

- **High-entropy secrets:** `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings (e.g. `openssl rand -base64 32`). Because `Fe26.2` runs `integrity.iterations` of PBKDF2 before verifying the HMAC, high `integrity.iterations` increases CPU cost per forged ticket — prefer high-entropy secrets with low `iterations`, or rate-limit untrusted requests.
- **Bound untrusted ticket length:** `Fe26.2` has no built-in `maxLength`. Reject oversized input strings before calling `unseal`.
- **Raw `Uint8Array` keys with `aes-128-ctr`:** Always use a 16-byte encryption `Uint8Array` (separate from a 32-byte integrity `Uint8Array`) when using `aes-128-ctr` with raw keys. WebCrypto infers AES key size from byte length, so a 32-byte `Uint8Array` silently uses AES-256-CTR (incompatible with `@hapi/iron` and `iron-webcrypto` v3).
- **Unauthenticated low-level helpers:** `encrypt` and `decrypt` provide confidentiality only (no MAC and no padding-oracle protection). Always verify an HMAC over IV and ciphertext before calling `decrypt` on untrusted input, or use `seal` / `unseal`.
- **Prototype pollution:** `JSON.parse` keeps `__proto__` as an own property. Pass a custom `decode` (such as `@hapi/bourne`'s `parse`) if you deep-merge unsealed values. Defense against a pre-existing polluted `Object.prototype` in host code is out of scope.
- **Replay and revocation:** Tickets are stateless bearer tokens until expiration. Track revoked ticket hashes or token IDs on the server if you need immediate revocation.

## Further Reading

- [CONTRIBUTING.md](CONTRIBUTING.md): Codebase layout, testing commands, and contributor guidelines.
- [CHANGELOG.md](CHANGELOG.md): Release history.
- [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md): License attribution for `@hapi/iron`.

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
