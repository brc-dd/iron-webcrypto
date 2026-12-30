# iron-webcrypto (v1)

[![version](https://npmx.dev/api/registry/badge/version/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![license](https://npmx.dev/api/registry/badge/license/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![install size](https://npmx.dev/api/registry/badge/size/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![monthly downloads](https://npmx.dev/api/registry/badge/downloads-month/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto)

Encrypt and authenticate stateless JSON data into compact, URL-safe `Fe26.2` tickets using WebCrypto.

`iron-webcrypto` v1 is a WebCrypto-based replacement for [`@hapi/iron`](https://github.com/hapijs/iron) (`Fe26.2`) built strictly on standard WebCrypto and `Uint8Array` APIs with zero runtime dependencies. Unlike v2 and v3, every function that uses WebCrypto takes the implementation as its first argument.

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
import * as Iron from 'https://raw.githubusercontent.com/brc-dd/iron-webcrypto/v1.2.4/mod.ts'
```

</details>

- **Runtimes:** Node.js 14+, Deno v1/v2, Bun, and edge runtimes.
- **TypeScript:** Supports TypeScript 5.6+.
- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## Usage

Full API documentation is generated from the TypeScript types and doc comments on [jsDocs](https://www.jsdocs.io/package/iron-webcrypto/v/1.2.4), [npmx](https://npmx.dev/package-docs/iron-webcrypto/v/1.2.4), and [JSR](https://jsr.io/@brc-dd/iron@1/doc). Background: [`@hapi/iron` docs](https://hapi.dev/module/iron/).

### WebCrypto Provider

Pass a WebCrypto implementation as the first argument to every function that performs cryptography:

| Runtime | Provider |
| --- | --- |
| Node.js 19+, Deno, Bun, edge runtimes | `globalThis.crypto` |
| Node.js 15–18 | `require('crypto').webcrypto` |
| Node.js 14 | [`@peculiar/webcrypto`](https://github.com/PeculiarVentures/webcrypto) v1 |

On Node.js 14, pin or override `webcrypto-core@1.8.1` (`webcrypto-core@1.9.x` uses syntax unsupported on Node.js 14). On Node.js 15+, [`uncrypto`](https://github.com/unjs/uncrypto) also works as a provider.

### Seal and Unseal

`seal` takes the WebCrypto provider, a value, a password, and options; `unseal` takes the provider and ticket with the same password and options (an `Fe26.2` ticket does not record its cipher or iteration settings). Spread `Iron.defaults` (or copy it with `Iron.clone`) to customize options:

```ts
const options = { ...Iron.defaults, ttl: 60 * 60 * 1000 } // 1 hour

const ticket = await Iron.seal(crypto, { user: 42 }, password, options)
const value = await Iron.unseal(crypto, ticket, password, options)
```

Without a `ttl` (or with `ttl: 0`), tickets never expire. `seal` serializes values with `JSON.stringify` (so `Date` becomes a string and `NaN` becomes `null`), and `unseal` returns `Promise<unknown>` — always validate the returned value before using it, especially across releases where older tickets may still be active.

### Passwords

String passwords must be at least 32 characters (`minPasswordlength`). Because `defaults` uses 1 PBKDF2 iteration, string passwords must be high-entropy random strings (for example, `openssl rand -base64 32`). You can also pass a raw `Uint8Array` key buffer (bypassing PBKDF2): 32 bytes for `aes-256-cbc`, 16 bytes for `aes-128-ctr`, and at least 32 bytes for integrity.

For password rotation, pass `{ id, secret }` (or `{ id, encryption, integrity }` for separate per-step keys) to `seal`, and pass a key-ID map to `unseal` where `'default'` handles tickets without an ID:

```ts
const ticket = await Iron.seal(
  crypto,
  { user: 42 },
  { id: 'k2', secret: newPassword },
  Iron.defaults,
)

const passwords = { default: oldPassword, k2: newPassword }
const value = await Iron.unseal(crypto, ticket, passwords, Iron.defaults)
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

To customize a nested step option, spread both `Iron.defaults` and the step (or use `Iron.clone(Iron.defaults)`):

```ts
const options = {
  ...Iron.defaults,
  encryption: { ...Iron.defaults.encryption, iterations: 10_000 },
}
```

### Low-Level Helpers

Most callers only need `seal` and `unseal`. These additional `@hapi/iron` exports and encoding utilities are available when needed:

| Export | Description |
| --- | --- |
| `generateKey(crypto, password, options)` | Derives a `CryptoKey` (and `salt`) from a string password, or imports a raw `Uint8Array` key, plus `iv` for encryption algorithms. |
| `encrypt(crypto, password, options, data)` | Encrypts a UTF-8 string without authentication. |
| `decrypt(crypto, password, options, data)` | Decrypts without authentication and returns a string (requires `options.iv` and, for string passwords, `options.salt`; invalid UTF-8 bytes decode as `U+FFFD`). |
| `hmacWithPassword(crypto, password, options, data)` | Produces an unpadded base64url HMAC digest and salt over a string. |
| `algorithms` | Key size, IV size, and WebCrypto algorithm metadata. |
| `macPrefix`, `macFormatVersion` | `'Fe26.2'` and `'2'`. |
| `randomBits(crypto, bits)` | Returns cryptographically random bytes (`Math.ceil(bits / 8)` bytes). |
| `clone(options)` | Clones `SealOptions` along with its `encryption` and `integrity` steps. |
| `stringToBuffer(value)`, `bufferToString(value)` | Convert between UTF-8 strings and `Uint8Array`. |
| `base64urlEncode(input)`, `base64urlDecode(input)` | Convert between bytes and unpadded base64url. |

### Errors

Failures reject with an `Error` matching `@hapi/iron` messages. `unseal` validates incoming tickets in the following order:

| Message | Condition |
| --- | --- |
| `Incorrect number of sealed components` | Input is not a string with 8 `*`-separated fields. |
| `Wrong mac prefix` | First field is not `Fe26.2`. |
| `Invalid expiration` | Expiration contains non-digit characters. |
| `Expired seal` | Expiration plus `timestampSkewSec` has passed (checked before HMAC). |
| `Cannot find password: <id>` | Password map has no entry for `<id>` (`default` for ID-less tickets; non-`\w` IDs show as `[invalid]`, and IDs over 64 chars are truncated with `...`). |
| `Bad hmac value` | Ticket was modified or the integrity password/options differ. |

If the HMAC verifies but encryption keys or options differ, `aes-256-cbc` typically rejects with a WebCrypto `OperationError`, while `aes-128-ctr` decrypts to invalid UTF-8 and rejects with a `TextDecoder` `TypeError`.

Invalid JSON payloads reject with `JSON.parse`'s `SyntaxError` (which may quote payload fragments, so do not expose it to clients). An empty decrypted payload unseals as `null`.

Return the same unauthenticated response to clients regardless of the failure message, and never log raw tickets.

## Security Considerations

- **High-entropy secrets:** `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings (e.g. `openssl rand -base64 32`). Because `Fe26.2` runs `integrity.iterations` of PBKDF2 before verifying the HMAC, high `integrity.iterations` increases CPU cost per forged ticket — prefer high-entropy secrets with low `iterations`, or rate-limit untrusted requests.
- **Bound untrusted ticket length:** `Fe26.2` has no built-in `maxLength`. Reject oversized input strings before calling `unseal`.
- **Raw `Uint8Array` keys with `aes-128-ctr`:** Always use a 16-byte encryption `Uint8Array` (separate from a 32-byte integrity `Uint8Array`) when using `aes-128-ctr` with raw keys. WebCrypto infers AES key size from byte length, so a 32-byte `Uint8Array` silently uses AES-256-CTR (incompatible with `@hapi/iron` and `iron-webcrypto` v3).
- **Unauthenticated low-level helpers:** `encrypt` and `decrypt` provide confidentiality only (no MAC and no padding-oracle protection). Always verify an HMAC over IV and ciphertext before calling `decrypt` on untrusted input, or use `seal` / `unseal`.
- **Prototype pollution:** `JSON.parse` keeps `__proto__` as an own property. Validate or strip `__proto__` before deep-merging unsealed values. Defense against a pre-existing polluted `Object.prototype` in host code is out of scope.
- **`base64urlDecode` is non-canonical:** The exported `base64urlDecode` helper accepts optional `=` padding and ignores unused trailing bits, so different encoded strings can decode to the same bytes. Do not key caches or revocation lists on the encoded text when acting on the decoded bytes.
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
