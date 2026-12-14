# Security

This page says how to report a problem, what a ticket protects, and what the package leaves to you. Section 11 of [SPEC.md](SPEC.md) has the reasoning behind the format.

## Report a problem

Do not open a public issue for a vulnerability. Use the [private report form](https://github.com/brc-dd/iron-webcrypto/security/advisories/new) of the repository on GitHub.

Say which version of the package and which runtime you used, and add a script or a ticket that shows the problem. Leave real secrets out.

Fe26.3 has not had an independent security review.

## What a ticket protects

- Nobody reads the value without the key.
- Nobody makes a ticket that unseals, or changes one so that it still unseals, without the key.
- A ticket that was sealed with one `aad` does not unseal with another.
- A ticket that has expired does not unseal, once the tolerance for clocks has passed.
- A ticket has exactly one text. No other spelling of it unseals.

## What the package trusts

Only the ticket is hostile. The package parses it strictly, authenticates it before it uses anything in it, and gives one answer, `INTEGRITY`, to everything that fails to authenticate.

Your own code is trusted. The package checks every argument once, when you call, and does not defend you against your own process:

- It reads an object with ordinary property access, so it reads what an object inherits. A polluted `Object.prototype` can supply a `ttl`, an `aad` or a codec.
- A codec, a clock and the legacy `encode` and `decode` are your code. What they return is checked for its kind and no further.
- Bytes have to be a `Uint8Array` of the same realm. One from another realm, such as a `node:vm` context, is not accepted.

WebCrypto is trusted too: to compute its primitives, to compare a MAC or a tag in constant time, and to copy the bytes of a key when it imports one.

## What a ticket does not protect

- **Against whoever holds it.** A ticket is a bearer token. Its holder can present it until it expires, as often as they like, and the package cannot revoke it. Set a `ttl`, and keep a list on the server for tickets that have to end early or work only once.
- **Its own shape.** The key id, the algorithm, the expiration and the length of the value can be read from the ticket.
- **Against whoever has the secret.** They can unseal and forge every ticket of that key.
- **A weak secret.** `hkdf-sha256` does not make a guessable secret harder to guess. Use random bytes, or a KDF for passphrases with a cost that fits.
- **Passphrases that PBKDF2 takes as one.** A passphrase and the same passphrase followed by a zero byte give the same key. So do a passphrase that is longer than the block of the hash and the hash of that passphrase.
- **More than the hash gives.** With `hkdf-sha1` no key has more than 160 bits of strength.

## What a failure shows

`MALFORMED` and `UNRECOGNIZED` are decided before a ticket is authenticated. Anyone can cause them, and they tell which key ids and algorithms a sealer lists. `INTEGRITY` is the same for a forged ticket, another key, another `aad` and a WebCrypto that fails, and it has no `cause`.

A message shows a name, an id or a number. It never shows a secret, a password, a salt, an `aad`, a payload or the body of a ticket. A name that comes from a ticket is quoted, escaped and cut at 40 characters. The legacy message `Cannot find password` is the exception: it ends with the id of the ticket as it came in, so escape a legacy message before you log it.

The `cause` of `ENCODE` and `DECODE` is what your codec threw, and it can hold a part of a payload. Do not send it to a client.

A wrong check value fails faster than a wrong tag, because nothing is decrypted after it. Section 11 of the spec says why that tells an attacker nothing.

## Secrets in memory

`createSealer` copies a secret and overwrites its copy once WebCrypto has imported it. A sealer overwrites the key material of a ticket when the ticket is done. Both entries import every key as not extractable. The package cannot erase a secret that is text, because a string cannot be overwritten, and it never changes the bytes that you passed in.

## The legacy entry

Fe26.2 is here for the tickets that exist. It has no `aad`, and its defaults run PBKDF2 with one iteration, so a password has to be random.

Legacy `unseal` reads any object as a set of passwords by id. Do not give it the `{ id, secret }` record that `seal` takes. With that record, a genuine ticket is rejected. A ticket that someone sealed with the id text as the password is accepted, when the id has 32 characters or more. Pass the password itself, or a set such as `{ k1: password }`.
