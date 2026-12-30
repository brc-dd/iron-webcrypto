# iron-webcrypto

[![version](https://npmx.dev/api/registry/badge/version/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![license](https://npmx.dev/api/registry/badge/license/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![install size](https://npmx.dev/api/registry/badge/size/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![monthly downloads](https://npmx.dev/api/registry/badge/downloads-month/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto)

Encrypt and authenticate stateless data into compact, URL-safe tickets using WebCrypto.

`iron-webcrypto` seals values into tamper-proof strings called **tickets** and unseals them when they come back. It is built for anything a server hands to a client and later needs to trust again: encrypted session cookies, expiring invite links, or OAuth `state` parameters. Because it relies strictly on the standard Web Cryptography API with zero dependencies, the same code runs on Node.js, Deno, Bun, and edge runtimes.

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

The example above generates a new random secret on every run, so tickets stop working after a restart. In production, generate a secret once and load it from your environment or secret store (see [Secrets](#secrets)).

> **Coming from `@hapi/iron` or `iron-webcrypto` v1/v2?** Version 3 introduces the `Fe26.3` ticket format. Existing `Fe26.2` tickets remain supported through `iron-webcrypto/legacy`. See [Migration](#migration) for a zero-downtime upgrade path.

## Installation

`iron-webcrypto` is an ESM package with zero dependencies (Node.js 22.12+ also supports `require()`).

```sh
# npm / pnpm / yarn / bun
npm install iron-webcrypto

# Deno
deno add npm:iron-webcrypto

# JSR
npx jsr add @brc-dd/iron
```

When installed from JSR, import from `@brc-dd/iron` and `@brc-dd/iron/legacy`.

- **Runtimes:** Tested on Node.js 22, 24, 26, and 27, Deno, and Bun. See [Algorithms and Runtime Support](#algorithms-and-runtime-support) for per-runtime primitive availability.
- **TypeScript:** Requires TypeScript 5.7+ (5.8+ for CommonJS `require()` with `module: "nodenext"`) and an `exports`-aware `moduleResolution` (`"bundler"`, `"nodenext"`, or `"node16"`). If you use `@types/node` 24 or older (which omits the global `CryptoKey` type), add `"dom"` to your `tsconfig.json` `lib` array.
- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.

## Usage

Full API documentation is generated from the TypeScript types and doc comments on [jsDocs](https://www.jsdocs.io/package/iron-webcrypto), [npmx](https://npmx.dev/package-docs/iron-webcrypto/v/latest), and [JSR](https://jsr.io/@brc-dd/iron/doc).

### Secrets

A key requires a secret of at least 32 bytes. For a random secret, generate one with `openssl` and store it outside your codebase:

```sh
openssl rand -base64 32
```

```ts
const secret = process.env.SESSION_SECRET
if (!secret) throw new Error('SESSION_SECRET is not set')
```

Strings are UTF-8 encoded directly. `iron-webcrypto` never decodes hex or base64 and never normalizes Unicode. You can also pass a `Uint8Array` (copied internally so caller buffers are never mutated) or a pre-imported `CryptoKey` matching the key's KDF with `deriveBits` usage. WebCrypto does not expose key length on a `CryptoKey`, so make sure the underlying key is at least 32 bytes.

If your secret is a human-chosen passphrase rather than random bytes, use PBKDF2 or Argon2 instead of HKDF (see [Passphrases](#passphrases)).

### Creating a Sealer

Create one sealer at server startup and reuse it across requests. A sealer holds no per-request state, and its methods (`seal`, `unseal`, `needsReseal`) do not depend on `this`, so destructuring works fine.

```ts
import { createSealer, type Key } from 'iron-webcrypto'

const key: Key = { secret, kdf: 'hkdf-sha256' }

const sealer = await createSealer(key, {
  algorithm: 'aes-256-gcm',
  ttl: 60 * 60 * 1000, // 1 hour
})
```

`createSealer` validates all options, runs each key's KDF, and self-tests every configured algorithm, so misconfigurations or missing WebCrypto primitives fail at startup rather than on the first request. Unknown option names are ignored, so watch for typos (especially `ttl`) when passing options from a variable or JavaScript.

`unseal` returns `Promise<unknown>`. Always validate the returned value before using it, especially across releases where older tickets may still be active.

### Expiration and Clock Skew

Set a default lifetime in milliseconds with `ttl`, or override it on an individual call:

```ts
const shortLived = await sealer.seal({ user: 42 }, { ttl: 5 * 60 * 1000 })
const permanent = await sealer.seal({ user: 42 }, { ttl: 0 })
```

Without a `ttl` (or with `ttl: 0`), tickets never expire. Because server clocks rarely agree to the millisecond, `unseal` allows 60 seconds (`60_000` ms) past expiration by default. You can change that window with `clockTolerance`.

### Cookies and Ticket Size

`Fe26.3` tickets only use the characters `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, and `*`, so they can go straight into a cookie or URL without encoding:

```ts
const ticket = await sealer.seal({ user: 42 })
const cookie = `session=${ticket}; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax`
```

Browsers typically limit cookies to about 4,096 bytes including name and attributes. Set `maxLength` so oversized payloads reject with `ENCODE` instead of being silently dropped by the browser:

```ts
const sealer = await createSealer(key, {
  algorithm: 'aes-256-gcm',
  ttl: 60 * 60 * 1000,
  maxLength: 4000,
})
```

With `aes-256-gcm`, a ticket adds around 130 characters of overhead plus 4 characters per 3 bytes of payload. The default `maxLength` is `65_536`. `unseal` rejects longer strings immediately with `MALFORMED`, before any parsing or cryptography runs.

Keep in mind that tickets are stateless bearer tokens: anyone holding a valid ticket can present it until it expires. If you need immediate logout or single-use links, track revoked ticket hashes or token IDs on the server.

### Key and Algorithm Rotation

Pass an array of keys or algorithms to rotate without logging everyone out. The **first** key and **first** algorithm seal new tickets; **all** listed keys and algorithms can unseal existing ones.

In multi-server deployments, roll out a new key in two steps:

1. Deploy the new key **after** the current key so every server can unseal it.
2. Move the new key to the **front** so servers begin sealing with it.

```ts
const sealer = await createSealer(
  [
    { id: 'k2', secret: newSecret, kdf: 'hkdf-sha256' }, // seals & unseals
    { secret: oldSecret, kdf: 'hkdf-sha256' }, // unseals only
  ],
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)
```

- Key IDs are public, case-sensitive strings of up to 32 characters (`[A-Za-z0-9_-]`). At most one key can omit `id`. Never rename an active key's `id`, or its existing tickets will fail with `UNRECOGNIZED`.
- Once your longest `ttl` plus `clockTolerance` has elapsed, remove the old key. For non-expiring (`ttl: 0`) tickets, set an explicit retirement cutoff since they never time out.
- If a secret leaks, remove it immediately. Do **not** silently re-seal its tickets onto a new key, or forged tickets would be upgraded into valid ones.
- Every ticket derives fresh keys from a 24-byte random nonce, so normal ticket volume alone does not require rotating a key.

To migrate valid tickets to the primary key or algorithm before they expire, check `needsReseal(ticket)` **after** `unseal` succeeds. Treat replacement as optional so a re-seal failure (for example, `ENCODE` when a longer key ID pushes a ticket over `maxLength`) does not fail a valid read:

```ts
const value = await sealer.unseal(ticket)

if (sealer.needsReseal(ticket)) {
  const expiration = ticket.split('*')[3] // '' for non-expiring tickets
  const remaining = Number(expiration) - Date.now() - 1000 // use the sealer's `now()` if customized
  if (!expiration || remaining > 0) {
    try {
      // Passing `ttl: 0` keeps non-expiring tickets permanent (overriding a finite sealer default).
      ticket = await sealer.seal(value, { ttl: expiration ? remaining : 0 })
    } catch (error) {
      console.warn(
        'Skipped ticket re-seal:',
        error instanceof Error ? error.message : error,
      )
    }
  }
}
```

If the ticket was sealed with per-call `aad`, pass that same `aad` when re-sealing. Never log the raw ticket.

### Binding Context with `aad`

Additional Authenticated Data (`aad`) cryptographically binds a ticket to external context (such as a tenant, purpose, or user ID) without storing that data inside the ticket. `unseal` must receive the exact same `aad` parts or it rejects with `INTEGRITY`.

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

`aad` accepts a string, a `Uint8Array`, or an array of them. Sealer-level parts come before per-call parts in a single length-prefixed list, so `['ab', 'c']` and `['a', 'bc']` never collide, while `aad: undefined` binds nothing. Because both levels share one list, a ticket sealed with per-call `aad: 'invite'` and no sealer `aad` will unseal on a sealer configured with `aad: 'invite'` under the same key — to isolate sealers sharing a key, give every sealer its own distinct sealer-level `aad` (or separate keys).

### Custom Codecs

By default, `iron-webcrypto` uses its built-in strict JSON codec (`json`). It accepts only values that round-trip cleanly through JSON: `null`, booleans, finite numbers, strings, dense plain arrays, plain objects, and `JSON.rawJSON()` values (`undefined` object properties are omitted and `-0` becomes `0`). Values that `JSON.stringify` would silently coerce or drop (`NaN`, `Infinity`, `Date`, `Map`, class instances, sparse arrays, symbol keys, or objects with a `toJSON` method) are rejected with `ENCODE`. Because serialization is recursive, payloads nested thousands of levels deep can hit the runtime call-stack limit and reject with `ENCODE`.

To seal custom types or binary formats like CBOR or MessagePack, pass a `codec`:

```ts
import type { Codec } from 'iron-webcrypto'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true }) // strips a leading BOM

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

- `encode` must be synchronous and return a `Uint8Array`. `decode` can be synchronous or async and runs only on authentic, unexpired tickets.
- Errors thrown by `encode` or `decode` are wrapped in `IronError` (`ENCODE` or `DECODE`) with the original error on `cause`. `createSealer` does not invoke your codec at setup, so codec bugs surface on the first `seal` or `unseal`.
- The default `json` codec keeps `__proto__` as an ordinary own property. Strip or validate it if you deep-merge unsealed values into other objects.

### Passphrases

If your secret is a human-chosen passphrase (still at least 32 bytes), stretch it with `pbkdf2-*` or `argon2*`. The passphrase KDF runs once inside `createSealer` to derive a 32-byte master key, and fast HKDF handles per-ticket keys:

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

Or with Argon2id, using the [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) 64 MiB profile for memory-constrained servers:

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

All KDF settings are part of the key's identity. Changing `name`, `salt`, `iterations`, `memory`, `passes`, `parallelism`, or `ticketKdf` produces incompatible derived keys, so treat any parameter change as a key rotation with a new `id`.

### Serverless Platforms

In serverless environments where secrets arrive per request or cold starts happen frequently, initialize the sealer lazily and cache its promise at module scope (assuming bindings are fixed per instance; if bindings can vary across requests, key the cache by configuration version):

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

Avoid running PBKDF2 or Argon2 on cold starts (some platforms also cap PBKDF2 iterations or omit Argon2). Either use a random 32-byte secret with `hkdf-sha256`, or pre-derive the 32-byte master key once offline (making sure the passphrase is at least 32 bytes) and deploy it base64-encoded:

```ts
const encoder = new TextEncoder()
const base = await crypto.subtle.importKey(
  'raw',
  encoder.encode(passphrase),
  'PBKDF2',
  false,
  ['deriveBits'],
)
const params = {
  name: 'PBKDF2',
  hash: 'SHA-256',
  salt: encoder.encode(salt),
  iterations: 600_000,
}
const bytes = new Uint8Array(await crypto.subtle.deriveBits(params, base, 256))

console.log(btoa(String.fromCharCode(...bytes))) // store as SESSION_SECRET
```

Decode the base64 string back to its 32 raw bytes in `getSealer` and pass them with the passphrase key's `ticketKdf` (passing the base64 string directly as `secret` derives a different key):

```ts
const secret = Uint8Array.from(atob(env.SESSION_SECRET), (char) => char.charCodeAt(0))
const key: Key = { secret, kdf: 'hkdf-sha256' }
```

The pre-derived key produces and unseals the exact same tickets as the original passphrase configuration.

## Error Handling

Invalid caller arguments reject with standard `TypeError` or `RangeError` (indicating a bug in your code). Every operational failure rejects with an `IronError` carrying a `code`:

| Code | Meaning |
| --- | --- |
| `MALFORMED` | Input is not a valid ticket, is non-canonical, or exceeds `maxLength`. |
| `UNRECOGNIZED` | Ticket references a key ID or algorithm not configured on the sealer. |
| `INTEGRITY` | Authentication failed (tampered ticket, wrong secret/KDF/AAD, or crypto error). |
| `EXPIRED` | Authentic ticket whose expiration plus `clockTolerance` has passed. |
| `DECODE` | Authentic, unexpired ticket whose payload failed codec decoding. |
| `ENCODE` | Payload failed codec encoding or the sealed ticket would exceed `maxLength`. |
| `UNSUPPORTED` | WebCrypto is missing or does not support a configured algorithm or KDF. |

Always match on `error.code` rather than `error.message` (main-entry messages are for diagnostics and may change between releases):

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

- Return the same unauthenticated response to clients regardless of `code`, and clear invalid cookies so clients stop sending them.
- Never log raw tickets, and never expose `error.cause` to clients (`cause` on `ENCODE`/`DECODE` comes from your codec and may quote payload content). `INTEGRITY` never carries a `cause`.
- Only call `unseal` when a ticket is present. Missing cookies are normal unauthenticated traffic, not `MALFORMED` failures.

Tracking failure counts by `code` makes operational issues easier to spot:

| Code | Isolated failures | Sudden spike |
| --- | --- | --- |
| `MALFORMED` | Client sent non-ticket text. | Another format (such as `Fe26.2`) reaching this sealer unrouted. |
| `UNRECOGNIZED` | Ticket from another environment. | Retired key or algorithm still in circulation, or staggered rollout mismatch. |
| `INTEGRITY` | Tampered ticket or mismatched `aad`. | Servers disagree on secret, `kdf`, or `aad` (check for trailing newlines or base64 decoding mismatches). |
| `EXPIRED` | User returned after expiration. | Cookie `Max-Age` outlives ticket `ttl`, or host clock skew. |
| `DECODE` | Incompatible codec change. | Same — always a bug in your codec or payload migration. |

## Algorithms and Runtime Support

Start with **`aes-256-gcm`** and **`hkdf-sha256`**. They are fast, hardware-accelerated, and supported on every WebCrypto runtime. The remaining suites are available when compliance or interoperability requires them:

- **AEADs:** `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `aes-128-ocb`, `aes-192-ocb`, `aes-256-ocb`, `chacha20-poly1305`
- **Encrypt-then-MAC (`<cipher>+<mac>`):**
  - Ciphers: `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`
  - MACs: `hmac-<hash>`, `kmac128`, `kmac256`
- **KDFs:** `hkdf-<hash>`, `pbkdf2-<hash>`, `argon2d`, `argon2i`, `argon2id`
- **Hashes (`<hash>`):** `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`

Because `createSealer` probes every configured KDF and algorithm at startup, unsupported primitives fail fast with `IronError('UNSUPPORTED')`:

| Runtime | Unsupported Primitives |
| --- | --- |
| Node.js 24.8+, 26 & 27 | None (full support) |
| Deno 2.9 | HKDF and PBKDF2 with SHA-3 hashes |
| Bun 1.4 | AES-OCB, KMAC, and Argon2 |
| LLRT 0.10.0-beta | AES-OCB, KMAC, Argon2, and all SHA-3 primitives |
| Node.js 22 | AES-OCB, ChaCha20-Poly1305, KMAC, Argon2, and all SHA-3 primitives |
| Cloudflare Workers | Same as Node.js 22 (PBKDF2 capped at 100,000 iterations; ChaCha20-Poly1305 available via `webcrypto_modern_algorithms` flag) |
| Firefox 157, Safari 27.2 | Same as Node.js 22 |
| Chromium 156 | 192-bit AES, AES-OCB, KMAC, Argon2, and all SHA-3 primitives |

Support on [LLRT](https://github.com/awslabs/llrt), Cloudflare Workers, and browsers was verified in December 2026.

## Legacy Entry (`Fe26.2`)

`iron-webcrypto/legacy` seals and unseals `Fe26.2` tickets interoperably with [`@hapi/iron`](https://github.com/hapijs/iron) and `iron-webcrypto` v1/v2. Use it while migrating existing tickets; prefer `createSealer` for new ones.

```ts
import { defaults, seal, unseal } from 'iron-webcrypto/legacy'

const password = process.env.LEGACY_PASSWORD! // at least 32 random characters
const ticket = await seal({ user: 42 }, password, defaults)
const value = await unseal(ticket, password, defaults) // { user: 42 }
```

### Passwords

String passwords must be at least 32 characters (`minPasswordlength`). Because `defaults` uses 1 PBKDF2 iteration, string passwords must be high-entropy random strings. You can also pass a raw `Uint8Array` key buffer (bypassing PBKDF2): 32 bytes for `aes-256-cbc`, 16 bytes for `aes-128-ctr`, and at least 32 bytes for integrity.

For password rotation, pass `{ id, secret }` (or `{ id, encryption, integrity }` for separate per-step keys) to `seal`, and pass a key-ID map to `unseal` where `'default'` handles tickets without an ID:

```ts
const ticket = await seal({ user: 42 }, { id: 'k2', secret: newPassword }, defaults)
const value = await unseal(ticket, { default: oldPassword, k2: newPassword }, defaults)
```

> **Important:** `unseal` treats every plain object as a `{ [id]: password }` map. Never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal` — wrap it in a map such as `{ [key.id]: key }` (or `{ default: key }` for ID-less tickets). See [SECURITY.md](SECURITY.md) for why.

In a password map, `undefined`, `null`, empty strings, and inherited properties are treated as missing (throwing `Cannot find password`), so unset environment variables fail cleanly. Passing a non-map `Password` applies it to every ticket regardless of key ID.

### Options

`defaults` holds `@hapi/iron`'s default options and is deeply frozen:

| Option | Default | Description |
| --- | --- | --- |
| `encryption.algorithm` | `'aes-256-cbc'` | `'aes-256-cbc'` or `'aes-128-ctr'`. |
| `integrity.algorithm` | `'sha256'` | HMAC-SHA-256 integrity algorithm. |
| `*.saltBits` | `256` | Random PBKDF2 salt length in bits (for string passwords). |
| `*.iterations` | `1` | PBKDF2 iterations (for string passwords). |
| `*.minPasswordlength` | `32` | Minimum string password length in UTF-16 code units. |
| `ttl` | `0` | Ticket lifetime in milliseconds (`0` disables expiration). |
| `timestampSkewSec` | `60` | Allowed clock skew past expiration, in seconds. |
| `localtimeOffsetMsec` | `0` | Local clock offset in milliseconds. |
| `encode`, `decode` | — | Optional string serializer/deserializer replacing strict JSON. |

Spread both the top-level object and any nested `encryption` or `integrity` step when customizing `defaults`:

```ts
const options = {
  ...defaults,
  ttl: 60 * 60 * 1000,
  encryption: { ...defaults.encryption, iterations: 10_000 },
}
```

Unlike `createSealer`, `Fe26.2` tickets do not embed cipher or iteration settings (so `unseal` must receive the same options used to `seal`), and `Fe26.2` has no `aad` or built-in `maxLength` (check untrusted ticket length before calling `unseal`).

### Error Messages

The legacy entry exposes the same `IronError` codes listed in [Error Handling](#error-handling) while keeping `@hapi/iron` 7.0.1 error messages for consumers matching on message strings. The deliberate differences are:

| Message | Condition |
| --- | --- |
| `Cannot find password: default` | Ticket has no ID and the map has no `'default'` entry (`@hapi/iron` omits `default`). |
| `Cannot find password: [invalid]` | Missing ID contains non-`\w` characters (IDs over 64 chars are truncated with `...`). |
| `Failed parsing sealed object JSON` | Payload is invalid UTF-8 or JSON, or `decode` threw. Parser details are omitted so payload bytes never leak (`cause` holds a plain `SyntaxError`, `TypeError` for invalid UTF-8, or the error thrown by `decode`). |
| `Data is not JSON serializable` | `encode` threw or returned a non-string / lone surrogate (`@hapi/iron` uses `Failed to stringify object`). |
| `Invalid expiration` | Expiration contains non-digits or has a leading zero. |
| `Incorrect number of sealed components` | Ticket is not a string or does not have 8 `*`-separated fields. |
| `Bad encrypted value` | Decryption failed under a valid HMAC (including malformed IV or ciphertext). |

Unsupported WebCrypto primitives reject with `IronError('UNSUPPORTED')`, and invalid caller arguments reject with `TypeError` or `RangeError` (such as `Key buffer (password) too large` or `Bad options: <field>`).

## Migration

Existing `Fe26.2` tickets remain fully interoperable with `iron-webcrypto/legacy`, so you can upgrade in two stages: first switch imports to `iron-webcrypto/legacy` with zero wire-format changes, then migrate to `Fe26.3` on your own schedule. Comparisons below are against `@hapi/iron` 7.0.1, `iron-webcrypto` 1.2.1, and `iron-webcrypto` 2.0.0 (later maintenance releases of `v1` and `v2` already include some of these fixes).

### Step 1: Switch to `iron-webcrypto/legacy`

#### From `iron-webcrypto` v1

Remove the leading `crypto` argument and update the import:

```diff
- import * as Iron from 'iron-webcrypto'
+ import * as Iron from 'iron-webcrypto/legacy'

- const ticket = await Iron.seal(crypto, value, password, Iron.defaults)
+ const ticket = await Iron.seal(value, password, Iron.defaults)

- const value = await Iron.unseal(crypto, ticket, password, Iron.defaults)
+ const value = await Iron.unseal(ticket, password, Iron.defaults)
```

- CommonJS `require('iron-webcrypto/legacy')` requires Node.js 22.12+. On Deno, import `npm:iron-webcrypto/legacy` instead of `deno.land/x/iron`.
- Custom WebCrypto implementations must be installed on `globalThis.crypto` with `globalThis.CryptoKey` also defined.
- Empty decrypted payloads now reject with `DECODE` instead of returning `null`.
- `base64urlEncode`, `base64urlDecode`, `stringToBuffer`, `bufferToString`, and the `RawPassword` type have been removed (use `password.Hash[string]` in place of `RawPassword`).
- Everything under v2 and the shared changes below also applies.

#### From `iron-webcrypto` v2

```diff
- import * as Iron from 'iron-webcrypto'
+ import * as Iron from 'iron-webcrypto/legacy'
```

- Custom `encode`/`decode` errors are now wrapped in `IronError` (`ENCODE`/`DECODE`) with the original error on `cause`.
- Array subclasses and arrays with extra properties (such as regex match results) are rejected by the default strict JSON encoder (v2 serialized them as plain arrays).
- Legacy types (`Key`, `Algorithms`, `GenerateKeyOptions`, `HmacResult`, `HMacResult`, `_Algorithm`) have been removed alongside the low-level helpers.

#### From `@hapi/iron`

```diff
- const Iron = require('@hapi/iron')
+ import * as Iron from 'iron-webcrypto/legacy'
```

- Use a namespace import (`import * as Iron`) or `require()`; default imports (`import Iron`) are not supported. Node `Buffer` is a `Uint8Array`, so raw key buffers continue to work.
- Errors are `IronError` rather than Boom errors (`isBoom` and `output` are absent).
- `__proto__` is kept as an own property rather than rejected; pass a custom `decode` such as [`@hapi/bourne`](https://github.com/hapijs/bourne)'s `parse` if you need `@hapi/iron`'s rejection behavior.

#### Shared Changes

- **HMAC before expiration:** `unseal` resolves the password and verifies the HMAC before checking expiration, so an expired ticket with a missing password ID or bad HMAC rejects with `Cannot find password` or `Bad hmac value` instead of `Expired seal`.
- **Strict JSON and UTF-8:** `seal` uses strict JSON by default (pass `{ ...defaults, encode: JSON.stringify }` to keep permissive serialization), and `unseal` no longer strips a leading UTF-8 BOM silently (strip it in a custom `decode` if needed).
- **Exact encryption key buffer length:** Oversized encryption buffers throw `RangeError('Key buffer (password) too large')`. v1 and v2 silently upgraded a 32-byte buffer for `aes-128-ctr` to AES-256 (unreadable by `@hapi/iron` and v3); reseal any such tickets with a 16-byte encryption buffer before upgrading, or let them expire.
- **Strict options and frozen `defaults`:** `defaults` is deeply frozen, `seal` ignores both `salt` and `iv` on step options and requires `saltBits` for string passwords, `id` must be a string, password map lookups check own properties only, and options (`ttl`, `iterations`, `timestampSkewSec`, `saltBits`, `minPasswordlength`, `localtimeOffsetMsec`) are strictly validated (omitting `ttl`, `timestampSkewSec`, or `minPasswordlength` for string passwords, passing `null` for `ttl` or `localtimeOffsetMsec`, or passing a negative `ttl` throws `TypeError` or `RangeError`).
- **Removed helpers:** The legacy entry operates on complete tickets only:

| Removed Export | Replacement |
| --- | --- |
| `encrypt`, `decrypt`, `generateKey`, `hmacWithPassword` | Removed (use `seal`/`unseal` or WebCrypto directly). |
| `algorithms`, `macPrefix`, `macFormatVersion` | Removed (`Fe26.2` tickets start with `Fe26.2*`). |
| `clone(defaults)` | Object spread (`{ ...defaults, encryption: { ...defaults.encryption } }`). |
| `randomBits(bits)` | `crypto.getRandomValues(new Uint8Array(Math.ceil(bits / 8)))`. |

### Step 2: Migrate to `Fe26.3`

Run an `Fe26.3` sealer (with its own secret) alongside legacy `unseal`, routing incoming tickets by prefix (`Fe26.2*` vs `Fe26.3*`). If your application wraps legacy tickets (such as a `v2.` version prefix) or uses non-default `Fe26.2` options (custom `iterations`, `aes-128-ctr`, or `decode`), keep that routing and read the expiration from the inner ticket after it authenticates:

```ts
import { defaults, unseal as unsealLegacy } from 'iron-webcrypto/legacy'

const legacyOptions = defaults
let value: unknown

if (ticket.length <= 65_536 && ticket.startsWith('Fe26.2*')) {
  value = await unsealLegacy(ticket, legacyPasswords, legacyOptions)

  // Opportunistic re-seal: keep the valid legacy session if re-sealing fails.
  // Compute remaining lifetime with the legacy reader's clock (including `localtimeOffsetMsec`).
  const expiration = ticket.split('*')[5]
  const sourceNow = Math.floor(Date.now() + (legacyOptions.localtimeOffsetMsec ?? 0))
  const remaining = expiration ? Number(expiration) - sourceNow - 1000 : 0
  const destNow = Date.now() // use the sealer's `now()` if customized
  const canReseal =
    !expiration ||
    (Number.isSafeInteger(remaining) &&
      remaining > 0 &&
      Number.isSafeInteger(destNow + remaining))

  if (canReseal) {
    try {
      // Passing `ttl: 0` keeps non-expiring legacy tickets permanent (overriding a finite sealer default).
      ticket = await sealer.seal(value, { ttl: expiration ? remaining : 0 })
    } catch (error) {
      console.warn(
        'Skipped legacy ticket re-seal:',
        error instanceof Error ? error.message : error,
      )
    }
  }
} else {
  value = await sealer.unseal(ticket)
}
```

- **Keep authentication separate from migration:** Always validate `value` for both paths. Treat a re-seal failure (for example, `ENCODE` near `maxLength`, or an out-of-range legacy `ttl`) as keeping the old ticket rather than failing the request, and never log the raw ticket.
- **Size, clock, and expiration policy:** `Fe26.3` tickets are typically ~100 characters shorter than string-password `Fe26.2` tickets, but overhead varies by cipher, MAC, key-ID length, and KDF (for example, raw-key `Fe26.2` or `aes-256-cbc+hmac-sha512` with a long key ID can make `Fe26.3` longer) — measure your actual configuration against `maxLength` and cookie size limits (including cookie name and attributes). Decide explicitly whether non-expiring legacy tickets should stay permanent (`ttl: 0`) or adopt the new sealer's default TTL (omit `ttl`), and cap or skip re-sealing if a legacy ticket has a non-safe-integer expiration.

Option equivalents between `iron-webcrypto/legacy` and `createSealer` (all `createSealer` durations are in milliseconds):

| Legacy Entry | `createSealer` |
| --- | --- |
| `ttl` | `ttl` |
| `timestampSkewSec: 60` | `clockTolerance: 60_000` |
| `localtimeOffsetMsec` | `now` (custom clock function) |
| `encryption`, `integrity` | `algorithm` (single suite name) |
| `iterations`, `saltBits` | Key `kdf` (only for passphrase KDFs) |
| `minPasswordlength` | Removed (secrets are always at least 32 bytes) |
| `encode`, `decode` (strings) | `codec` (`Uint8Array`) |
| Password map (`{ [id]: password }`) | Key array (first seals, all unseal) |
| `'default'` map entry | Key without an `id` |
| Separate `encryption`/`integrity` passwords | Removed (one secret per key) |

In multi-server deployments, roll out in two steps: first deploy dual-format unsealing without the re-seal block so every server can read both formats while new tickets stay on `Fe26.2`; once all servers are updated, enable re-sealing and switch sealing to `sealer.seal`.

Remove `iron-webcrypto/legacy` once old tickets expire (note that `defaults.ttl` is `0`, so legacy tickets sealed with `defaults` never expire on their own).

## Further Reading

- [SPEC.md](SPEC.md): Wire format specification and test vectors for `Fe26.3` and `Fe26.2`.
- [SECURITY.md](SECURITY.md): Threat model, security guarantees, and vulnerability reporting.
- [CONTRIBUTING.md](CONTRIBUTING.md): Codebase layout, conventions, testing, and release process.
- [CHANGELOG.md](CHANGELOG.md): Release history.
- [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md): License attribution for `@hapi/iron`.

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
