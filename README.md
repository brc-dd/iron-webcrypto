# iron-webcrypto

Seal a value into a ticket that only your key can unseal.

iron-webcrypto seals a value into a ticket, which is encrypted and authenticated text. It is built on WebCrypto, so the same code runs on Node.js, Deno and Bun. Hand the ticket to a client in a cookie or a link, and unseal it when it comes back. A ticket does not unseal when it was changed, when another key sealed it, or when it has expired.

```ts
import { createSealer } from 'iron-webcrypto'

const secret = crypto.getRandomValues(new Uint8Array(32))

const sealer = await createSealer(
  { secret, kdf: 'hkdf-sha256' },
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)

const ticket = await sealer.seal({ user: 42 }) // 'Fe26.3**A256GCM*1797251620080*2kdPuz_7QSnA...'
const value = await sealer.unseal(ticket) // { user: 42 }
```

This secret is new at every start, so a restart ends every ticket. [Choose a secret](#choose-a-secret) says how to make one that stays. `hkdf-sha256` and `aes-256-gcm` are the pair to start with, and `ttl` is the lifetime of a ticket in milliseconds, here one hour.

Use it for anything that your server hands to a client and gets back later: a session in a cookie, a link that expires, the `state` of an OAuth flow. The server stores nothing, so it cannot revoke a ticket. A ticket ends when it expires.

If you come from [`@hapi/iron`](https://github.com/hapijs/iron) or from version 1 or 2, your tickets are Fe26.2 tickets. Version 3, which this page describes, seals a new kind, Fe26.3, and its sealers do not unseal Fe26.2 tickets. `iron-webcrypto/legacy`, the legacy entry, still seals and unseals them, and [Migration](#migration) has the steps.

## Install

iron-webcrypto needs a runtime with WebCrypto. Its tests run on Node.js 22, 24 and 26, on Deno and on Bun. Not every runtime has every algorithm, and [Algorithms and runtimes](#algorithms-and-runtimes) says which.

```sh
npm install iron-webcrypto

# with Deno
deno add npm:iron-webcrypto
```

The package is ESM only. It has no dependencies and comes with its types.

Run it on a server. A secret that reaches a browser is no longer a secret.

## Usage

The [API reference](https://www.jsdocs.io/package/iron-webcrypto) on jsDocs lists every option and type. This section goes through what you need first.

### Choose a secret

A secret has 32 bytes or more, and it has to be random. `openssl` prints one:

```sh
openssl rand -base64 32
```

Keep the secret outside the code, in the environment or in a secret store. Pass it as text or as a `Uint8Array`. iron-webcrypto uses the text itself, as UTF-8, and does not decode hex or Base64. So the secret is the text that `openssl` prints, not the 32 bytes behind it.

If a person chose the secret, see [Use a passphrase](#use-a-passphrase).

### Create a sealer

Create one sealer when the server starts, and keep it:

```ts
import { createSealer, type Key } from 'iron-webcrypto'

const key: Key = { secret, kdf: 'hkdf-sha256' }
const sealer = await createSealer(key, { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 })
```

A key is a secret and its key derivation function (KDF). `hkdf-sha256` is the KDF for a random secret. Of the options, you have to give only `algorithm`. Give a `ttl` as well, because without one a ticket never expires.

`createSealer` checks every argument and runs the KDF. Then it seals and unseals a test value with every key and every algorithm. So a wrong argument, or an algorithm that the runtime lacks, shows when the server starts and not at the first request.

`createSealer` ignores an option whose name it does not know. In JavaScript, a misspelled `ttl` then gives tickets that never expire. TypeScript reports the name.

`seal` returns a ticket. `unseal` returns the value, or rejects with an `IronError` whose `code` says why. [Errors](#errors) lists the codes. The value comes back as `unknown`. An older release of your code can have sealed it, so check its shape before you use it.

### Set an expiration

`ttl` is the lifetime of a ticket in milliseconds. Set it for the sealer, or for one ticket:

```ts
const ticket = await sealer.seal({ user: 42 }, { ttl: 5 * 60 * 1000 })
```

Without a `ttl`, a ticket never expires. `ttl: 0` on a call says the same for one ticket. `unseal` rejects an expired ticket with `EXPIRED`.

Two servers rarely agree on the time to the second. So `unseal` still accepts a ticket for 60 seconds after its expiration. The sealer option `clockTolerance` changes that, in milliseconds.

### Rotate keys

To change the secret without ending every session, put a new key in front of the old one, and give it an `id`:

```ts
const sealer = await createSealer(
  [
    { id: 'k2', secret: newSecret, kdf: 'hkdf-sha256' }, // seals
    key, // still unseals
  ],
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)
```

The first key seals. Every key unseals, and a ticket names the key that sealed it by its id. An id has up to 32 characters of `A-Z a-z 0-9 _ -`. One key can go without an id, so the old key works as it is. Do not give it an id now, or its tickets no longer unseal.

With more than one server, deploy the new key behind the old one first. Move it to the front when every server has it, or a server that does not know the new key rejects the new tickets.

The tickets of the old key unseal until they expire. The last one expires one `ttl` after you stopped sealing with the old key. Then remove the old key. If your tickets never expire, the old key has to stay.

`algorithm` takes a list in the same way. The first algorithm seals, and every one of them unseals.

To move a ticket to the new key before it expires, seal its value again. `needsReseal` tells you whether a key or an algorithm other than the first sealed a ticket. It compares the start of the text and verifies nothing, so ask it only about a ticket that has unsealed:

```ts
const value = await sealer.unseal(ticket)

if (sealer.needsReseal(ticket)) {
  const expiration = ticket.split('*')[3] // '' for a ticket that never expires
  const left = Number(expiration) - Date.now() - 1000
  if (!expiration) ticket = await sealer.seal(value)
  else if (left > 0) ticket = await sealer.seal(value, { ttl: left })
}
```

The fields of a ticket are joined by `*`, and the fourth is its expiration. `unseal` has authenticated it with the rest, so you can trust it. A ticket without an expiration gets the `ttl` of the sealer. For any other ticket, pass the time that is left as the `ttl`, less a second, so that the new ticket does not outlive the old one.

Send the new ticket to the client. If you sealed the old one with an `aad` on the call, pass the `aad` again.

### Bind a ticket with `aad`

`aad`, short for additional authenticated data, binds a ticket to something outside it, such as what the ticket is for or whose it is. `unseal` needs the same `aad` again:

```ts
const sealer = await createSealer(key, { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000, aad: 'invite' })

const ticket = await sealer.seal({ user: 42 }, { aad: 'team-7' })

await sealer.unseal(ticket, { aad: 'team-7' }) // { user: 42 }
await sealer.unseal(ticket, { aad: 'team-8' }) // rejects with INTEGRITY
```

The `aad` is not stored in the ticket and does not make it longer. An `aad` is text, a `Uint8Array` or a list of them, and each item is a part. The sealer's parts come first, then the parts of the call, and they form one list.

So it makes no difference whether a part comes from the sealer or from the call. If two sealers have to stay apart, give them different keys, or a first part that differs.

An `aad` that is `undefined` binds nothing. Check the value before you pass it.

### Seal values other than JSON

Without a `codec`, iron-webcrypto seals a value as JSON. The JSON codec does not take a value that JSON cannot hold: `NaN`, a `Date`, a `Map`, an instance of a class, an array with a hole, an object with `toJSON`. `seal` then rejects with `ENCODE`. A property that is `undefined` is the exception: the codec leaves it out, as `JSON.stringify` does.

To seal such a value, convert it first, or pass a codec. `encode` turns a value into bytes, the payload, and `decode` turns the payload back:

```ts
import type { Codec } from 'iron-webcrypto'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

const codec: Codec = {
  encode: (value) => encoder.encode(JSON.stringify(value)),
  decode: (payload) => JSON.parse(decoder.decode(payload)),
}

const sealer = await createSealer(key, { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000, codec })
```

This codec seals what `JSON.stringify` makes of a value, so a `Date` comes back as text. It also seals `undefined`, as a ticket that does not unseal. The JSON codec is strict to keep such surprises out. To get a `Date` back as a `Date`, put the two functions of another serializer in the same places. `fatal: true` makes the decoder throw on bytes that are not UTF-8. Without it, the decoder replaces them.

If a codec throws, `seal` rejects with `ENCODE` and `unseal` with `DECODE`. The thrown value is the `cause`. `createSealer` does not try your codec, so a mistake in it shows only at the first `seal`.

### Fit a ticket into a cookie

A cookie has room for about 4,096 bytes, and its name and attributes take some of them. `maxLength` makes `seal` reject with `ENCODE` when a ticket would be longer:

```ts
const sealer = await createSealer(key, { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000, maxLength: 4000 })
```

With `aes-256-gcm` and a `ttl`, a ticket has about 130 characters, plus four for every three bytes of the payload. It has only the characters `A-Z a-z 0-9 - _ . *`, so it needs no encoding in a cookie or in a URL.

Without `maxLength`, a ticket can have up to 65,536 characters. `unseal` rejects a longer text with `MALFORMED` before it does any work on it.

### Use a passphrase

If a person chose the secret, use a KDF that is made for passphrases. A passphrase needs 32 bytes or more, as a random secret does:

```ts
const sealer = await createSealer(
  {
    secret: passphrase,
    kdf: { name: 'pbkdf2-sha256', salt, iterations: 600_000, ticketKdf: 'hkdf-sha256' },
  },
  { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
)
```

600,000 iterations is what [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2) asks of PBKDF2 with SHA-256. `salt` is random and not secret, and `openssl rand -base64 16` prints one. Like the secret, it goes in as text. It has to stay the same, or the old tickets no longer unseal. `ticketKdf` is the HKDF that makes the key of each ticket from the result.

The KDF runs once, in `createSealer`, and not for every ticket.

Argon2 takes other numbers:

```ts
import type { Argon2Options } from 'iron-webcrypto'

const kdf: Argon2Options = {
  name: 'argon2id',
  salt,
  memory: 65_536,
  passes: 3,
  parallelism: 4,
  ticketKdf: 'hkdf-sha256',
}
```

These are the numbers of [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) for a machine with little memory. `memory` is in kibibytes, so this is 64 MiB. If the machine does not have the memory that you name, the system can kill the process before any error is thrown.

If the runtime does not accept one of these values, such as an Argon2 salt under 8 bytes, `createSealer` rejects with `UNSUPPORTED`. The runtime's error is the `cause`.

## Algorithms and runtimes

Use `aes-256-gcm` with `hkdf-sha256`. The pair runs on every runtime that the tests cover. The other names are for a system that has to follow a rule about its algorithms.

An algorithm is one of these:

| You write                 | It means                                                          |
| ------------------------- | ----------------------------------------------------------------- |
| `aes-256-gcm`             | AES-GCM with a 256-bit key. Also `aes-128-gcm` and `aes-192-gcm`. |
| `aes-256-ocb`             | AES-OCB, in the same three sizes.                                 |
| `chacha20-poly1305`       | ChaCha20-Poly1305.                                                |
| `aes-256-cbc+hmac-sha256` | A cipher with a MAC.                                              |

A cipher is `aes-128`, `aes-192` or `aes-256` with `-cbc` or `-ctr`. A MAC is `kmac128`, `kmac256`, or `hmac-` with a hash. A hash is `sha1`, `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384` or `sha3-512`.

A KDF is one of these:

| You write       | It means                                                |
| --------------- | ------------------------------------------------------- |
| `hkdf-sha256`   | HKDF with a hash, for a random secret.                  |
| `pbkdf2-sha256` | PBKDF2 with a hash, for a passphrase.                   |
| `argon2id`      | Argon2, for a passphrase. Also `argon2i` and `argon2d`. |

Leave `sha1` to the cases where another system needs it. `hkdf-sha1` limits the strength of every ticket to 160 bits.

The WebCrypto of the runtime decides which of these names work. Try your configuration on the runtime that you deploy to. If `createSealer` resolves there, the runtime has everything that you listed.

Of the runtimes that the tests cover, only the newer Node.js has all of them:

| Runtime                | It lacks                                                            |
| ---------------------- | ------------------------------------------------------------------- |
| Node.js 24.19 and 26.7 | Nothing.                                                            |
| Deno 2.9.9             | HKDF and PBKDF2 with a SHA-3 hash.                                  |
| Bun 1.4.5              | AES-OCB, KMAC and Argon2.                                           |
| Node.js 22.23          | AES-OCB, ChaCha20-Poly1305, KMAC, Argon2 and everything with SHA-3. |

## Errors

A call rejects in one of two ways. For a wrong argument it rejects with a `TypeError` or a `RangeError`, and the fix is in your code. Every other failure is an `IronError` with a `code`:

| Code           | It says                                                                                  |
| -------------- | ---------------------------------------------------------------------------------------- |
| `MALFORMED`    | The text is not an Fe26.3 ticket, or it is longer than `maxLength`.                      |
| `INTEGRITY`    | The ticket did not authenticate. It was changed, or the key or the `aad` is another one. |
| `EXPIRED`      | The ticket is authentic and past its expiration.                                         |
| `UNRECOGNIZED` | The ticket names a key or an algorithm that the sealer does not list.                    |
| `DECODE`       | The ticket is authentic, and the codec could not read its payload.                       |
| `ENCODE`       | The codec did not take the value, or the ticket would be longer than `maxLength`.        |
| `UNSUPPORTED`  | The runtime cannot do what the configuration asks.                                       |

The first four codes are about the ticket. Treat the client as one without a ticket. The last three are about your code or your configuration.

Around `unseal`, an `IronError` always means that this ticket did not unseal. Every other error is a mistake in the code:

```ts
import { IronError } from 'iron-webcrypto'

let session: unknown

if (cookie) {
  try {
    session = await sealer.unseal(cookie)
  } catch (error) {
    if (!(error instanceof IronError)) throw error
    console.warn(error.code, error.message)
  }
}
```

Answer the client in the same way for every code, and keep the code and the message for your log. Do not log the ticket. Whoever reads it there can present it. Match on `code`, because a message can change between releases. The `cause` of an error is what the codec or the runtime threw. It can hold a part of a payload, so do not send it to the client. A log that holds it holds a part of a payload too.

The ticket itself is never a wrong argument. `unseal` rejects whatever is not a ticket with `MALFORMED`, even a value that is not text. That is why the handler calls `unseal` only for a request that has a ticket. Without the check, every request without one counts as a failure.

Count the failures by code. One failure and many failures usually have different causes:

| Code           | One usually means                                                  | Many usually mean                                                                                      |
| -------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------ |
| `MALFORMED`    | Someone sent text that is no ticket.                               | Tickets of another format reach this sealer, such as old ones that are not routed to the legacy entry. |
| `UNRECOGNIZED` | A ticket from another deployment.                                  | A key or an algorithm was removed while its tickets are still out.                                     |
| `INTEGRITY`    | A forged or changed ticket, or one that is bound to another `aad`. | Different secrets under one id, or an `aad` that the two sides build differently.                      |
| `EXPIRED`      | The user came back late.                                           | A clock that is off.                                                                                   |
| `DECODE`       | The codec changed.                                                 | The same. The cause is always in your code.                                                            |

## Security

A ticket is encrypted and authenticated. Nobody reads or changes the value without the key, and a ticket that was sealed with one `aad` does not unseal with another.

Fe26.3 has not had an independent security review.

These limits are worth knowing:

- A ticket is a bearer token. Whoever holds it can present it until it expires, as often as they like, and iron-webcrypto cannot revoke it. Set a `ttl`. To revoke a ticket, or to let one work only once, keep a list on the server. A ticket has exactly one text, so you can use the text to look it up in that list.
- A ticket does not hide its key id, its algorithm, its expiration or the length of the value. Only the value itself is encrypted.
- A ticket does not protect against whoever has the secret. They can unseal and forge every ticket of its key.
- The JSON codec does not drop a `__proto__` property. It returns one as an ordinary property of the value. If your code merges unsealed values into other objects, drop the property first.

## The legacy entry

`iron-webcrypto/legacy` is the legacy entry. It seals and unseals Fe26.2 tickets, for tickets that are already out. For new ones, use `createSealer`.

```ts
import { defaults, seal, unseal } from 'iron-webcrypto/legacy'

const ticket = await seal({ user: 42 }, password, defaults) // 'Fe26.2**3d2b02895d7bf4dc997cc4532909cfd7...'
const value = await unseal(ticket, password, defaults) // { user: 42 }
```

A password is text of 32 characters or more. `defaults` runs PBKDF2 with one iteration, which adds nothing to a weak password, so the password has to be random.

Sealing has two steps, encryption and integrity. The integrity step is an HMAC over the rest of the ticket. A password can also be a `Uint8Array`, and the legacy entry then uses its bytes as the raw key of a step. For encryption, the `Uint8Array` needs the exact size of the key, which is 32 bytes for `aes-256-cbc` and 16 for `aes-128-ctr`. For integrity, it needs 32 bytes or more.

To rotate passwords, `seal` takes a password with an id, and `unseal` takes a set of passwords by id. For a ticket without an id, `unseal` uses the password under `default`:

```ts
const ticket = await seal({ user: 42 }, { id: 'k2', secret: newPassword }, defaults)
const value = await unseal(ticket, { default: oldPassword, k2: newPassword }, defaults)
```

`unseal` reads any object as such a set, so the `{ id, secret }` object of `seal` does not work there. To give each step a password of its own, pass `encryption` and `integrity` instead of `secret`.

`defaults` holds the options as `@hapi/iron` has them:

| Option                    | What it does                                                                              |
| ------------------------- | ----------------------------------------------------------------------------------------- |
| `encryption`, `integrity` | The two steps. Each has an `algorithm`, `saltBits`, `iterations` and `minPasswordlength`. |
| `algorithm`               | `aes-256-cbc` or `aes-128-ctr` for encryption, `sha256` for integrity.                    |
| `saltBits`                | The size of the random salt for a text password. In `defaults`, 256.                      |
| `iterations`              | The PBKDF2 iterations for a text password. In `defaults`, 1.                              |
| `minPasswordlength`       | The shortest text password that is accepted. In `defaults`, 32.                           |
| `ttl`                     | The lifetime of a ticket in milliseconds. In `defaults`, 0, which is no expiration.       |
| `timestampSkewSec`        | How many seconds past its expiration a ticket still unseals. In `defaults`, 60.           |
| `localtimeOffsetMsec`     | Milliseconds that are added to the clock. In `defaults`, 0.                               |

Two more options are not in `defaults`. `encode` and `decode` are functions from a value to text and back, and they replace the JSON codec.

`defaults` is frozen. Copy it to change an option, and copy the step as well when the option is inside one:

```ts
const options = { ...defaults, ttl: 60 * 60 * 1000 }
const slower = { ...defaults, encryption: { ...defaults.encryption, iterations: 10_000 } }
```

The legacy entry has the codes that [Errors](#errors) lists, and it keeps the messages of the older versions. An expired ticket, for example, rejects with the code `EXPIRED` and the message `Expired seal`. One message carries text from the ticket. `Cannot find password` ends with the id as the ticket gives it, so escape a message before you log it.

## Migration

`@hapi/iron`, version 1 and version 2 all seal Fe26.2 tickets. The legacy entry unseals their tickets, and they unseal what it seals. So you can move in two stages, and the second can wait. First change the import to `iron-webcrypto/legacy`. Then move to Fe26.3 when it suits you.

This section compares with `@hapi/iron` 7.0.1, with version 1.2.1 and with version 2.0.0. [CHANGELOG.md](CHANGELOG.md) lists the changes of every release.

### From version 2

```diff
- import * as Iron from 'iron-webcrypto'
+ import * as Iron from 'iron-webcrypto/legacy'
```

`seal`, `unseal` and `defaults` take what they took. [What changed for everyone](#what-changed-for-everyone) applies, and two things more.

A `Uint8Array` for encryption needs the exact size of the key. Versions 1 and 2 took a longer one for `aes-128-ctr` and then encrypted with AES-256, which `@hapi/iron` cannot unseal. Version 3 rejects such a key, so it does not unseal those tickets either. If you have them, seal them again under version 2 before you upgrade, with 16 bytes for `encryption` and 32 bytes for `integrity`. Or let them expire.

If a payload starts with a byte-order mark, `unseal` no longer drops the mark. Versions 1 and 2 dropped it. Such a payload is rare. It now reaches your `decode` with the mark, and without a `decode`, `unseal` rejects with `Failed parsing sealed object JSON`.

### From version 1

Version 1 took the WebCrypto implementation as its first argument. Since version 2, the package uses the global `crypto`, so drop the argument:

```diff
- import * as Iron from 'iron-webcrypto'
+ import * as Iron from 'iron-webcrypto/legacy'

- const ticket = await Iron.seal(crypto, value, password, Iron.defaults)
+ const ticket = await Iron.seal(value, password, Iron.defaults)

- const value = await Iron.unseal(crypto, ticket, password, Iron.defaults)
+ const value = await Iron.unseal(ticket, password, Iron.defaults)
```

Version 2 brought three more changes, and they still hold. The package is ESM only, where version 1 also shipped CommonJS. `defaults` is frozen, so copy it to change an option, as [The legacy entry](#the-legacy-entry) shows. And `seal` takes strict JSON only. Version 1 used `JSON.stringify`, which silently turns `NaN` into `null` and a `Date` into text. Version 3 rejects such a value with `Data is not JSON serializable`. To seal as before, pass `encode: JSON.stringify` in the options.

Four helpers are gone: `base64urlEncode`, `base64urlDecode`, `stringToBuffer` and `bufferToString`. The type `RawPassword` is gone too, and `password.Hash[string]` is the same type. On Deno, import `npm:iron-webcrypto/legacy` instead of `https://deno.land/x/iron`.

Then go on with [From version 2](#from-version-2).

### From `@hapi/iron`

```diff
- const Iron = require('@hapi/iron')
+ import * as Iron from 'iron-webcrypto/legacy'
```

`seal` and `unseal`, the options and the password forms are those of `@hapi/iron`, and its tickets unseal as they are. [What changed for everyone](#what-changed-for-everyone) applies, and five things more:

- The package is ESM only and runs on WebCrypto, without `node:crypto` and without `Buffer`. A raw key can be any `Uint8Array`. A `Buffer` is one, so it still works.
- An error is not a Boom error. It has no `isBoom` and no `output`. Two messages differ as well. A value that does not seal is `Data is not JSON serializable`, and a ticket without an id that finds no password is `Cannot find password: default`.
- `defaults` is frozen. Copy it to change an option, as [The legacy entry](#the-legacy-entry) shows.
- `seal` takes strict JSON only, as [From version 1](#from-version-1) describes. With `encode: JSON.stringify` it seals as `@hapi/iron` does.
- A payload with a `__proto__` property unseals, with the property as an ordinary one. `@hapi/iron` rejects such a payload. To reject it as `@hapi/iron` does, pass a `decode` that throws on the property, such as the `parse` of [`@hapi/bourne`](https://github.com/hapijs/bourne).

### What changed for everyone

- A failure is an `IronError` with a `code`, or a `TypeError` or a `RangeError` for a wrong argument. Before, it was a plain `Error`, or a Boom error in `@hapi/iron`. The messages stay, with one exception: `Failed parsing sealed object JSON` no longer ends with the message of the parser. Version 1 threw the error of the parser itself.
- `unseal` checks the HMAC before the expiration. For a ticket that was changed and has also expired, it rejects with `Bad hmac value`. Before, the message was `Expired seal`.
- `seal` and `unseal` check every option that they use. `ttl` has to be a whole number that is not negative, and `iterations` a whole number. `unseal` needs `timestampSkewSec`. Without it, the older versions unsealed expired tickets. If you pass `defaults` or a copy of it, nothing changes for you.
- `seal` ignores `salt` and `iv` inside `encryption` and `integrity`, and for a text password it always needs `saltBits`. Before, `salt` and `iv` replaced the random salt and the random IV of a ticket.

These exports are gone. The legacy entry works on whole tickets only:

| Before                                                  | Instead                                                             |
| ------------------------------------------------------- | ------------------------------------------------------------------- |
| `encrypt`, `decrypt`, `generateKey`, `hmacWithPassword` | Gone. Nothing replaces them.                                        |
| `algorithms`, `macPrefix`, `macFormatVersion`           | Gone. An Fe26.2 ticket starts with `Fe26.2*`.                       |
| `clone(defaults)`, in versions 1 and 2                  | A copy with spread, as [The legacy entry](#the-legacy-entry) shows. |
| `randomBits(bits)`, in versions 1 and 2                 | `crypto.getRandomValues(new Uint8Array(Math.ceil(bits / 8)))`       |
| The types of those functions                            | Gone with them.                                                     |

### Move to Fe26.3

Fe26.3 gives you three things:

- With a text password, a ticket is about 100 characters shorter.
- A KDF for passphrases runs once, when you create the sealer. The PBKDF2 of Fe26.2 runs twice for every `seal` and twice for every `unseal`.
- You can bind a ticket with `aad`.

Create a sealer next to the legacy calls, and give it a secret of its own. Then the old password can go when the legacy calls go. An Fe26.2 ticket starts with `Fe26.2*`, so the start of a ticket shows which function unseals it:

```ts
import { defaults, unseal } from 'iron-webcrypto/legacy'

let value: unknown

if (ticket.startsWith('Fe26.2*')) {
  value = await unseal(ticket, passwords, defaults)

  const expiration = ticket.split('*')[5] // '' for a ticket that never expires
  const left = Number(expiration) - Date.now() - 1000
  if (!expiration) ticket = await sealer.seal(value)
  else if (left > 0) ticket = await sealer.seal(value, { ttl: left })
} else {
  value = await sealer.unseal(ticket)
}
```

The second half of the first branch moves the ticket to Fe26.3, as [Rotate keys](#rotate-keys) does for a key. In an Fe26.2 ticket the expiration is the sixth field, and the HMAC covers it. Send the new ticket to the client.

With more than one server, deploy this code first, and seal new tickets with the sealer only when every server has it. An older server does not unseal an Fe26.3 ticket.

When the last Fe26.2 ticket has expired, remove the legacy calls. A ticket that was sealed with `defaults` never expires, so for those you decide how long the legacy calls stay.

## Development

iron-webcrypto is about 1,400 lines of TypeScript without a dependency. You need Deno.

```sh
deno task check     # format, lint, types, then the tests
deno task test      # the tests alone
deno task format    # rewrite the files in the project's format
```

CI runs the tests on Node.js and Bun as well, against the built package.

## Credits

iron-webcrypto began as a port of `@hapi/iron` to WebCrypto. The Fe26.2 format, and the functions and messages of the legacy entry, are the work of its authors:

```text
@hapi/iron
    Copyright (c) 2012-2022, Project contributors
    Copyright (c) 2012-2020, Sideway Inc
    All rights reserved.
    https://cdn.jsdelivr.net/npm/@hapi/iron@7.0.1/LICENSE.md
```

iron-webcrypto is MIT licensed. See [LICENSE.md](LICENSE.md).

## Sponsors

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg">
    <img alt="brc-dd's sponsors" src="https://cdn.jsdelivr.net/gh/brc-dd/static/sponsors.svg" />
  </a>
</p>
