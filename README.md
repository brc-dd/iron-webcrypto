# iron-webcrypto (v1)

[![version](https://npmx.dev/api/registry/badge/version/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![license](https://npmx.dev/api/registry/badge/license/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![install size](https://npmx.dev/api/registry/badge/size/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto) [![monthly downloads](https://npmx.dev/api/registry/badge/downloads-month/iron-webcrypto)](https://npmx.dev/package/iron-webcrypto)

WebCrypto-based replacement for `@hapi/iron` (`Fe26.2`), written using standard WebCrypto and `Uint8Array` APIs with zero runtime dependencies and dual ESM/CJS support.

> **Maintenance branch (`v1`):** For new projects, prefer `iron-webcrypto` v3 on the `main` branch (`Fe26.3` with AEAD, HKDF, `aad`, and `iron-webcrypto/legacy` for `Fe26.2` migration). This branch receives non-breaking security and bug fixes for existing v1 users (including Node.js 14+ via `@peculiar/webcrypto` v1, Deno v1 HTTPS imports, and older TypeScript versions). Note that `deno.land/x/iron` is read-only; install updates from npm, JSR, or GitHub raw URLs.

## Installation

```sh
# npm / pnpm / yarn / bun
npm install iron-webcrypto@^1

# Deno
deno add npm:iron-webcrypto@^1
```

<details>
<summary>JSR package and Deno HTTPS imports</summary>

```sh
npx jsr add @brc-dd/iron@^1
pnpm add jsr:@brc-dd/iron@^1
yarn add jsr:@brc-dd/iron@^1
deno add jsr:@brc-dd/iron@^1
bunx jsr add @brc-dd/iron@^1
```

```ts
import * as Iron from '@brc-dd/iron'
```

For Deno v1 / HTTPS imports over GitHub raw content:

```ts
import * as Iron from 'https://raw.githubusercontent.com/brc-dd/iron-webcrypto/v1.2.3/mod.ts'
```

</details>

## Usage

Refer to [`@hapi/iron`'s docs](https://hapi.dev/module/iron/) and [jsDocs](https://www.jsdocs.io/package/iron-webcrypto/v/1.2.3). The main difference in v1 is passing a WebCrypto implementation as the first argument to every function:

```ts
import * as Iron from 'iron-webcrypto'

const password = 'a_long_random_secret_please_change_me'
const sealed = await Iron.seal(crypto, { userId: 123 }, password, Iron.defaults)
const unsealed = await Iron.unseal(crypto, sealed, password, Iron.defaults)
```

Pass `globalThis.crypto` in Node.js 19+, Deno, Bun, and edge runtimes, `require('crypto').webcrypto` in Node.js 15–18, [`@peculiar/webcrypto`](https://github.com/PeculiarVentures/webcrypto) v1 on Node.js 14 (pin/override `webcrypto-core@1.8.1`, as `webcrypto-core@1.9.x` uses syntax unsupported on Node.js 14), or [`uncrypto`](https://github.com/unjs/uncrypto).

> **Important:** `unseal()` treats every plain object as a `{ [id]: password }` map (`default` handles tickets without an ID). Never pass a `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()` — wrap it in a map such as `{ [key.id]: key }`.

## Security Considerations

- **Server-side only:** Keep secrets on the server. Any secret shipped to a browser can be extracted and used to forge tickets.
- **High-entropy secrets:** `defaults` uses 1 PBKDF2 iteration, so string passwords must be high-entropy random strings (e.g., `openssl rand -base64 32`). Because `Fe26.2` runs `integrity.iterations` of PBKDF2 before verifying the HMAC, high `integrity.iterations` increases CPU cost per forged ticket—prefer high-entropy secrets with low `iterations`, or rate-limit untrusted requests.
- **Bound untrusted ticket length:** `Fe26.2` has no built-in `maxLength`. Reject oversized input strings before calling `unseal()`.
- **Raw `Uint8Array` keys with `aes-128-ctr`:** Always use a 16-byte encryption `Uint8Array` (separate from a 32-byte integrity `Uint8Array`) when using `aes-128-ctr` with raw keys. WebCrypto infers AES key size from byte length, so a 32-byte `Uint8Array` silently uses AES-256-CTR (incompatible with `@hapi/iron` and `iron-webcrypto` v3).
- **Unauthenticated low-level helpers:** `encrypt()` and `decrypt()` provide confidentiality only (no MAC and no padding-oracle protection). Always verify an HMAC over IV and ciphertext before calling `decrypt()` on untrusted input, or use `seal()` / `unseal()`.
- **Prototype pollution:** `JSON.parse` keeps `__proto__` as an own property. Validate or strip `__proto__` before deep-merging unsealed values. Defense against a pre-existing polluted `Object.prototype` in host code is out of scope.
- **`base64urlDecode` is non-canonical:** The exported `base64urlDecode` helper accepts optional `=` padding and ignores unused trailing bits, so different encoded strings can decode to the same bytes. Do not key caches or revocation lists on the encoded text when acting on the decoded bytes.
- **Replay and revocation:** Tickets are stateless bearer tokens until expiration. Track revoked ticket hashes or token IDs on the server if you need immediate revocation.

## Development

```sh
pnpm check            # format:check + lint (with type-check) + test
pnpm test:all         # run tests on Node.js, Bun, and Deno concurrently
pnpm build            # bundle ESM + CJS + .d.ts/.d.cts into dist/ and run publint
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for full contributor details.

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
