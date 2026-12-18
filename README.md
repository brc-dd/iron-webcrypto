# iron-webcrypto

Encrypt and authenticate stateless data into tamper-proof tickets using WebCrypto.

`iron-webcrypto` seals arbitrary values into compact, URL-safe strings called **tickets** and unseals them when they come back—ideal for encrypted cookies, signed expiring links, OAuth `state` parameters, and stateless sessions. Because it builds directly on the standard Web Cryptography API with zero dependencies, the same code runs on Node.js, Deno, Bun, and edge runtimes.

```ts
import { createSealer } from 'iron-webcrypto'

const secret = crypto.getRandomValues(new Uint8Array(32))

const sealer = await createSealer(
  { secret, kdf: 'hkdf-sha256' },
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)

const ticket = await sealer.seal({ user: 42 })
// 'Fe26.3**A256GCM*1797251620080*2kdPuz_7QSnA...'

const value = await sealer.unseal(ticket)
// { user: 42 }
```

The snippet above generates a fresh secret on every run, so tickets stop working after a restart. In production, generate a persistent secret once and load it from your environment or secret manager (see [Secrets](#secrets)).

> **Upgrading from `@hapi/iron` or `iron-webcrypto` v1/v2?** Version 3 introduces the **Fe26.3** ticket format. Your existing **Fe26.2** tickets remain fully supported through the `iron-webcrypto/legacy` entry point—see [Migration](#migration) for a zero-downtime upgrade path.

## Installation

`iron-webcrypto` is an ESM-only package with zero dependencies (Node.js 22+ also supports loading it via `require()`).

```sh
# npm / pnpm / yarn / bun
npm install iron-webcrypto

# Deno (via npm)
deno add npm:iron-webcrypto

# Deno (via JSR)
deno add jsr:@brc-dd/iron
```

When installing from JSR, replace `iron-webcrypto` and `iron-webcrypto/legacy` in your imports with `@brc-dd/iron` and `@brc-dd/iron/legacy`.

- **Runtimes:** Tested continuously on Node.js 22, 24, and 26, Deno, and Bun.
- **TypeScript:** Requires TypeScript 5.7+. If you use `@types/node` 22 (which omits the global `CryptoKey` type), include `"dom"` in your `tsconfig.json` `lib` array.
- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## Quick Guide

Full API documentation is generated directly from the TypeScript source and published on [JSR](https://jsr.io/@brc-dd/iron/doc) and [jsDocs](https://www.jsdocs.io/package/iron-webcrypto).

### Secrets

Every key requires a secret of **at least 32 bytes**. For random secrets, generate one with `openssl` and store it in your environment:

```sh
openssl rand -base64 32
```

```ts
const secret = process.env.SESSION_SECRET
if (!secret) throw new Error('SESSION_SECRET is not set')
```

Strings are UTF-8 encoded as-is—`iron-webcrypto` never decodes hex or Base64 and never Unicode-normalizes them. You can also pass a `Uint8Array` (copied and cleared internally after import) or a pre-imported `CryptoKey` with `deriveBits` usage.

If your secret is a human-chosen passphrase rather than random bytes, use PBKDF2 or Argon2 (see [Passphrases](#passphrases)).

### Creating a Sealer

Create a sealer once at startup and reuse it across requests. A sealer holds no mutable request state, and its methods (`seal`, `unseal`, `needsReseal`) can be safely destructured.

```ts
import { createSealer, type Key } from 'iron-webcrypto'

const key: Key = { secret, kdf: 'hkdf-sha256' }

const sealer = await createSealer(key, {
  algorithm: 'aes-256-gcm',
  ttl: 60 * 60 * 1000, // 1 hour
})
```

During `createSealer`, the package validates every option, runs every key's KDF, and self-tests each configured algorithm. Configuration mistakes or missing runtime primitives fail immediately at startup rather than on your first user request.

`unseal` returns `Promise<unknown>`—always validate the returned shape before trusting it, especially across deployments where older tickets may still be in circulation.

### Expiration and Clock Skew

Set a default lifetime in milliseconds with `ttl`, or override it per ticket:

```ts
const shortLived = await sealer.seal({ user: 42 }, { ttl: 5 * 60 * 1000 })
const permanent = await sealer.seal({ user: 42 }, { ttl: 0 })
```

Without a `ttl` (or with `ttl: 0`), tickets never expire. Because servers rarely have perfectly synchronized clocks, `unseal` accepts tickets up to `60_000` ms (60 seconds) past their expiration by default. Adjust this window with `clockTolerance` (in milliseconds).

### Storing Tickets in Cookies

Fe26.3 tickets contain only `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, and `*`, so they require no extra escaping in cookies or URLs:

```ts
const ticket = await sealer.seal({ user: 42 })
const cookie = `session=${ticket}; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax`
```

Browsers cap cookies around 4,096 bytes (including name and attributes). Set `maxLength` so oversized payloads fail fast with `ENCODE` instead of silently truncating in the browser:

```ts
const sealer = await createSealer(key, {
  algorithm: 'aes-256-gcm',
  ttl: 60 * 60 * 1000,
  maxLength: 4000,
})
```

With `aes-256-gcm`, a ticket adds ~130 characters of overhead plus 4 characters per 3 payload bytes. By default, `maxLength` is `65_536`; `unseal` rejects longer strings with `MALFORMED` before performing any parsing or cryptography.

Tickets are stateless bearer tokens: anyone holding a valid ticket can present it until it expires. If you need immediate revocation or single-use tokens, maintain a server-side revocation or nonce store.

### Key and Algorithm Rotation

Pass an array of keys (or algorithms) to rotate without invalidating active sessions. The **first** key and **first** algorithm seal new tickets; **all** listed keys and algorithms can unseal existing ones.

For multi-server deployments, roll out in two steps:

1. Deploy the new key **after** the current key so every server can unseal it.
2. Move the new key to the **front** so servers begin sealing with it.

```ts
const sealer = await createSealer(
  [
    { id: 'k2', secret: newSecret, kdf: 'hkdf-sha256' }, // primary: seals & unseals
    { secret: oldSecret, kdf: 'hkdf-sha256' }, // legacy: unseals only
  ],
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)
```

- Key IDs are public, case-sensitive strings of up to 32 characters (`[A-Za-z0-9_-]`). At most one key may omit `id`. Never rename an active key's `id` or its existing tickets will fail with `UNRECOGNIZED`.
- Once the longest `ttl` plus `clockTolerance` has elapsed, remove the old key.
- If a secret is compromised, remove it immediately—do **not** silently re-seal its tickets onto a new key, or forged tickets will become legitimate.
- Every ticket derives fresh per-ticket keys from a 24-byte random nonce, so normal usage volume alone does not require rotation.

To proactively migrate valid tickets onto the primary key/algorithm before they expire, check `needsReseal(ticket)` **after** `unseal` succeeds:

```ts
const value = await sealer.unseal(ticket)

if (sealer.needsReseal(ticket)) {
  const expiration = ticket.split('*')[3] // '' for non-expiring tickets
  const remaining = Number(expiration) - Date.now() - 1000
  if (!expiration) ticket = await sealer.seal(value, { ttl: 0 })
  else if (remaining > 0) ticket = await sealer.seal(value, { ttl: remaining })
}
```

If the ticket was sealed with per-call `aad`, pass the same `aad` when re-sealing.

### Binding Context with `aad`

Additional Authenticated Data (`aad`) cryptographically binds a ticket to external context—such as a route, tenant, or purpose—without storing that data inside the ticket. `unseal` must receive the exact same `aad` parts or it rejects with `INTEGRITY`.

```ts
const sealer = await createSealer(key, {
  algorithm: 'aes-256-gcm',
  ttl: 60 * 60 * 1000,
  aad: 'invite',
})

const ticket = await sealer.seal({ user: 42 }, { aad: 'team-7' })

await sealer.unseal(ticket, { aad: 'team-7' }) // { user: 42 }
await sealer.unseal(ticket, { aad: 'team-8' }) // rejects with IronError('INTEGRITY')
```

`aad` accepts a string, a `Uint8Array`, or an array of them. Sealer-level parts are prepended before per-call parts, and part boundaries are length-prefixed (`['ab', 'c']` and `['a', 'bc']` are distinct). Passing `aad: undefined` binds nothing, so validate untrusted context values before passing them.

### Custom Codecs

By default, `iron-webcrypto` uses its built-in strict JSON codec (`json`). It accepts only values that round-trip cleanly through JSON (`null`, booleans, finite numbers, strings, dense plain arrays, and plain objects; `undefined` object properties are omitted and `-0` becomes `0`). Values that `JSON.stringify` would silently coerce or drop—such as `NaN`, `Infinity`, `Date`, `Map`, class instances, sparse arrays, symbol keys, or objects with a `toJSON` method—reject with `ENCODE`.

To support custom types or binary formats (like CBOR or MessagePack), pass a `codec`:

```ts
import type { Codec } from 'iron-webcrypto'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

const permissiveJson: Codec = {
  encode: (value) => {
    const text = JSON.stringify(value)
    if (text === undefined) throw new TypeError('Value is not JSON-serializable')
    return encoder.encode(text)
  },
  decode: (payload) => JSON.parse(decoder.decode(payload)),
}

const sealer = await createSealer(key, {
  algorithm: 'aes-256-gcm',
  ttl: 60 * 60 * 1000,
  codec: permissiveJson,
})
```

- `encode` must be synchronous and return a `Uint8Array`; `decode` may be synchronous or async and runs only on authentic, unexpired tickets.
- Errors thrown in `encode` or `decode` are wrapped in `IronError` (`ENCODE` / `DECODE`) with the original error on `cause`.
- The default `json` codec preserves `__proto__` as a normal own property; sanitize unsealed objects if you deep-merge them into other objects.

### Passphrases

For human-chosen passphrases (still at least 32 bytes), use `pbkdf2-*` or `argon2*`. The passphrase KDF runs **once** during `createSealer` to derive a 32-byte master key, and fast HKDF derives per-ticket keys from it:

```ts
const sealer = await createSealer(
  {
    secret: passphrase,
    kdf: {
      name: 'pbkdf2-sha256',
      salt: process.env.SESSION_SALT!, // e.g. `openssl rand -base64 16`
      iterations: 600_000, // OWASP recommendation for PBKDF2-HMAC-SHA256
      ticketKdf: 'hkdf-sha256',
    },
  },
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)
```

Or with Argon2id (using [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) parameters for memory-constrained servers—64 MiB):

```ts
import type { Argon2Options } from 'iron-webcrypto'

const kdf: Argon2Options = {
  name: 'argon2id',
  salt: process.env.SESSION_SALT!, // at least 8 bytes; 16 random bytes recommended
  memory: 65_536, // KiB (64 MiB)
  passes: 3,
  parallelism: 4,
  ticketKdf: 'hkdf-sha256',
}
```

All KDF settings are part of the key's identity. Changing `name`, `salt`, `iterations`, `memory`, `passes`, `parallelism`, or `ticketKdf` produces incompatible derived keys—treat parameter changes as a key rotation with a new `id`.

### Serverless Platforms

In serverless environments where secrets arrive per-request or cold starts are frequent, lazily initialize and cache the sealer promise at module scope:

```ts
import { createSealer, type Sealer } from 'iron-webcrypto'

let sealerPromise: Promise<Sealer> | undefined

function getSealer(env: { SESSION_SECRET: string }): Promise<Sealer> {
  sealerPromise ??= createSealer(
    { secret: env.SESSION_SECRET, kdf: 'hkdf-sha256' },
    { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
  ).catch((error) => {
    sealerPromise = undefined
    throw error
  })
  return sealerPromise
}
```

Avoid running PBKDF2 or Argon2 on cold starts (and note that some platforms cap PBKDF2 iterations or omit Argon2). Either use a random 32-byte secret with `hkdf-sha256`, or pre-derive the 32-byte master key offline with WebCrypto and deploy that derived key with `kdf: 'hkdf-sha256'`—both configurations produce identical tickets.

## Error Handling

Invalid arguments throw standard `TypeError` or `RangeError` (indicating a bug in calling code). All operational failures reject with an `IronError` carrying a machine-readable `code`:

| Code           | Meaning                                                                         |
| -------------- | ------------------------------------------------------------------------------- |
| `MALFORMED`    | Input is not a valid ticket, is non-canonical, or exceeds `maxLength`.          |
| `UNRECOGNIZED` | Ticket references a key ID or algorithm not configured on the sealer.           |
| `INTEGRITY`    | Authentication failed (tampered ticket, wrong secret/KDF/AAD, or crypto error). |
| `EXPIRED`      | Authentic ticket whose expiration plus `clockTolerance` has passed.             |
| `DECODE`       | Authentic, unexpired ticket whose payload failed codec decoding.                |
| `ENCODE`       | Payload failed codec encoding or the sealed ticket would exceed `maxLength`.    |
| `UNSUPPORTED`  | WebCrypto is missing or does not support a configured algorithm or KDF.         |

Match on `error.code` rather than `error.message` (messages on the main entry are for diagnostics and may change between releases):

```ts
import { IronError } from 'iron-webcrypto'

let session: unknown

if (cookie) {
  try {
    session = await sealer.unseal(cookie)
  } catch (error) {
    if (!(error instanceof IronError)) throw error
    console.warn('Ticket rejected:', error.code)
  }
}
```

- Always return the same unauthenticated response to clients regardless of `code`, and clear invalid cookies so clients stop resending them.
- Never log raw tickets or `error.cause` where untrusted users can see them (`cause` on `ENCODE`/`DECODE` comes from your codec and may reference payload details). `INTEGRITY` never carries a `cause`.
- Only call `unseal` when a ticket is actually present; missing cookies are normal unauthenticated traffic, not `MALFORMED` errors.

## Algorithms and Runtime Support

Start with **`aes-256-gcm`** and **`hkdf-sha256`**—they work everywhere and provide strong, hardware-accelerated authenticated encryption. Other algorithms are available for compliance or interoperability requirements.

- **AEADs:** `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `aes-128-ocb`, `aes-192-ocb`, `aes-256-ocb`, `chacha20-poly1305`
- **Encrypt-then-MAC (`<cipher>+<mac>`):**
  - Ciphers: `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`
  - MACs: `hmac-<hash>`, `kmac128`, `kmac256`
- **KDFs:** `hkdf-<hash>`, `pbkdf2-<hash>`, `argon2d`, `argon2i`, `argon2id`
- **Hashes (`<hash>`):** `sha1` (legacy interop only), `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`

WebCrypto algorithm coverage varies across runtimes. Because `createSealer` self-tests every configured KDF and algorithm, unsupported choices fail fast with `IronError('UNSUPPORTED')`:

| Runtime            | Unsupported Primitives                                                                                                       |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------- |
| Node.js 24 & 26    | None (full support)                                                                                                          |
| Deno 2.9           | HKDF and PBKDF2 with SHA-3 hashes                                                                                            |
| Bun 1.4            | AES-OCB, KMAC, and Argon2                                                                                                    |
| Node.js 22         | AES-OCB, ChaCha20-Poly1305, KMAC, Argon2, and all SHA-3 primitives                                                           |
| Cloudflare Workers | Same as Node.js 22 (PBKDF2 capped at 100,000 iterations; ChaCha20-Poly1305 available via `webcrypto_modern_algorithms` flag) |

## Legacy Entry (`Fe26.2`)

`iron-webcrypto/legacy` seals and unseals **Fe26.2** tickets interoperably with [`@hapi/iron`](https://github.com/hapijs/iron) and `iron-webcrypto` v1/v2. Use it to read existing tickets during migration; prefer `createSealer` for new tickets.

```ts
import { defaults, seal, unseal } from 'iron-webcrypto/legacy'

const password = process.env.LEGACY_PASSWORD! // at least 32 characters
const ticket = await seal({ user: 42 }, password, defaults)
const value = await unseal(ticket, password, defaults) // { user: 42 }
```

For password rotation, pass `{ id, secret }` to `seal` and a key-ID map (`default` handles tickets without an ID) to `unseal`:

```ts
const ticket = await seal({ user: 42 }, { id: 'k2', secret: newPassword }, defaults)
const value = await unseal(ticket, { default: oldPassword, k2: newPassword }, defaults)
```

> **Important:** `unseal` treats every plain object as a `{ [id]: password }` map—never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal`. See [SECURITY.md](SECURITY.md) for details.

Customize `defaults` (which is deeply frozen) by spreading both the top-level object and any nested `encryption` or `integrity` step:

```ts
const options = {
  ...defaults,
  ttl: 60 * 60 * 1000,
  encryption: { ...defaults.encryption, iterations: 10_000 },
}
```

Key caveats compared to `createSealer`:

- `Fe26.2` has no `aad` and no built-in `maxLength`—bound untrusted ticket length before calling `unseal`.
- `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings.
- Tickets do not embed cipher or iteration settings; `unseal` must receive the same options used to `seal`.
- Raw `Uint8Array` encryption key buffers must match the exact cipher key length (32 bytes for `aes-256-cbc`, 16 bytes for `aes-128-ctr`); integrity buffers must be at least 32 bytes.
- Error messages preserve `@hapi/iron` wording for consumers matching on message strings, while also exposing `IronError.code`.

## Migration

### Step 1: Upgrade to `iron-webcrypto/legacy`

Your existing Fe26.2 tickets continue to unseal without any format change.

- **From `iron-webcrypto` v1:** Change the import to `iron-webcrypto/legacy` and remove the leading `crypto` argument from `seal` and `unseal`.
- **From `iron-webcrypto` v2:** Change the import from `iron-webcrypto` to `iron-webcrypto/legacy`.
- **From `@hapi/iron`:** Replace `@hapi/iron` with `iron-webcrypto/legacy`. Note that errors are `IronError` (not Boom errors), `defaults` is frozen, `seal` uses strict JSON by default (pass `encode: JSON.stringify` for permissive serialization), and `__proto__` is preserved as an own property (pass a custom `decode` such as [`@hapi/bourne`](https://github.com/hapijs/bourne)'s `parse` if you want to reject it).

Behavioral improvements shared across all upgrades into v3's legacy entry:

- `unseal` authenticates the HMAC **before** checking expiration.
- Options (`ttl`, `iterations`, `timestampSkewSec`, `saltBits`, `minPasswordlength`) are strictly validated.
- Password map lookups consult only own properties, and `id` must be a string.
- Raw encryption key buffers enforce exact key length (v1/v2 silently accepted oversized buffers for `aes-128-ctr`, upgrading them to AES-192/256).
- Leading UTF-8 BOMs are no longer stripped silently.
- Low-level internal exports (`encrypt`, `decrypt`, `generateKey`, `hmacWithPassword`, `clone`, `randomBits`, `algorithms`, `macPrefix`, `macFormatVersion`) have been removed.

### Step 2: Migrate to `Fe26.3`

Run a `Fe26.3` sealer alongside legacy `unseal`, routing by prefix (`Fe26.2*` vs `Fe26.3*`):

```ts
import { defaults, unseal as unsealLegacy } from 'iron-webcrypto/legacy'

let value: unknown

if (ticket.length <= 65_536 && ticket.startsWith('Fe26.2*')) {
  value = await unsealLegacy(ticket, legacyPasswords, defaults)

  const expiration = ticket.split('*')[5]
  const remaining = Number(expiration) - Date.now() - 1000
  if (!expiration) ticket = await sealer.seal(value, { ttl: 0 })
  else if (remaining > 0) ticket = await sealer.seal(value, { ttl: remaining })
} else {
  value = await sealer.unseal(ticket)
}
```

For multi-server deployments, deploy support for reading both formats first, then switch sealing to `sealer.seal` once all instances can unseal `Fe26.3`. Remove `iron-webcrypto/legacy` once old tickets expire.

## Documentation

- [SPEC.md](SPEC.md) — Formal, language-agnostic specification for `Fe26.3` and `Fe26.2`, including test vectors.
- [SECURITY.md](SECURITY.md) — Threat model, security properties, and vulnerability disclosure policy.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Architecture, conventions, testing, and release workflow.
- [CHANGELOG.md](CHANGELOG.md) — Release history.

## Credits & License

`iron-webcrypto` originated as a WebCrypto port of [`@hapi/iron`](https://github.com/hapijs/iron). The `Fe26.2` format and legacy error messages are derived from `@hapi/iron`:

```text
@hapi/iron
    Copyright (c) 2012-2022, Project contributors
    Copyright (c) 2012-2020, Sideway Inc
    All rights reserved.
    https://cdn.jsdelivr.net/npm/@hapi/iron@7.0.1/LICENSE.md
```

Licensed under the MIT License. See [LICENSE.md](LICENSE.md).

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
