# The Fe26.3 ticket format

This document describes two text formats for a sealed ticket: a value that is encrypted and authenticated under a secret key, with an optional expiration. Fe26.3 is the format of iron-webcrypto version 3. Fe26.2 is the format of `@hapi/iron` and of iron-webcrypto versions 1 and 2, and section 10 describes it, because version 3 still seals and unseals it.

The document names no programming language. Two implementations that follow it open each other's tickets when they hold the same key, the same algorithm and the same associated data. [README.md](README.md) is the guide to the package. The functions and options of the package are not described here.

## 1. Conventions

- Bytes are written in lowercase hex. `a || b` is `a` followed by `b`.
- `BE32(n)` and `BE64(n)` are the number `n` in 4 and in 8 bytes, the most significant byte first.
- `UTF8(t)` is the text `t` encoded as UTF-8. In Fe26.3, text that goes into a key or into the associated data has to be well-formed Unicode, with no surrogate that stands alone.
- base64url is the alphabet of RFC 4648, section 5, without padding. A base64url text is canonical when it is exactly what encoding its bytes gives: no padding, no other character, and the unused bits of its last character are zero.
- An implementation follows the rules of this document so that others open its tickets, and so that it refuses what they refuse. A sentence that names iron-webcrypto describes the package and not the format.
- A reader reports a failure in its own way. This document names each failure by the code that iron-webcrypto gives it, such as `MALFORMED`.
- The length of a ticket is counted in UTF-16 code units. For a ticket that a sealer wrote, that is its number of characters and of bytes.

## 2. The ticket

A ticket is six fields that are joined by `*`:

```text
Fe26.3*<key id>*<algorithm code>*<expiration>*<nonce>*<body>
Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*AuTWHQJrlHXwEJo3ULyua-Zo9Hfw1EW6w61c_cNXQH2vcsccuYj7BcwtpBuDWlNDHgM_pWBIRfMgaW-8uzdEOw
```

| Field          | Form                                                                                                           | Meaning                                                                             |
| -------------- | -------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| Prefix         | `Fe26.3`                                                                                                       | The format.                                                                         |
| Key id         | 0 to 32 characters of `A-Z a-z 0-9 _ -`                                                                        | Which key sealed the ticket. It is empty for the key that has no id.                |
| Algorithm code | A code of section 3. A reader takes any text without `*` in this field and looks it up in step 3 of section 8. | Which algorithm sealed the ticket.                                                  |
| Expiration     | Empty, or 1 to 16 digits `0-9`, the first of them not `0`                                                      | Milliseconds since 1970-01-01T00:00:00Z. Empty means that the ticket never expires. |
| Nonce          | 32 characters of the base64url alphabet                                                                        | 24 random bytes, fresh for every ticket.                                            |
| Body           | One or more characters, canonical base64url                                                                    | The encrypted payload and what authenticates it (section 7).                        |

The header of a ticket is its first five fields with their separators: all the text before the last `*`.

A ticket that a sealer wrote has only the characters `A-Z a-z 0-9 - _ . *`. A sealer has a longest ticket that it seals and unseals, 65,536 characters unless it is set up otherwise.

These rules leave a ticket exactly one text. Every field of the header is authenticated as text, and the body has one canonical encoding. No padding, no other spelling of the body and no extra character gives a second text that unseals.

## 3. Algorithms

An algorithm is an AEAD, or a cipher with a MAC. There are 7 AEADs and 6 times 9 pairs, 61 algorithms in all.

| AEAD                | Code      | Primitive                    | Key      | IV       | Tag      |
| ------------------- | --------- | ---------------------------- | -------- | -------- | -------- |
| `aes-128-gcm`       | `A128GCM` | AES-GCM                      | 16 bytes | 12 bytes | 16 bytes |
| `aes-192-gcm`       | `A192GCM` | AES-GCM                      | 24 bytes | 12 bytes | 16 bytes |
| `aes-256-gcm`       | `A256GCM` | AES-GCM                      | 32 bytes | 12 bytes | 16 bytes |
| `aes-128-ocb`       | `A128OCB` | AES-OCB (RFC 7253)           | 16 bytes | 12 bytes | 16 bytes |
| `aes-192-ocb`       | `A192OCB` | AES-OCB (RFC 7253)           | 24 bytes | 12 bytes | 16 bytes |
| `aes-256-ocb`       | `A256OCB` | AES-OCB (RFC 7253)           | 32 bytes | 12 bytes | 16 bytes |
| `chacha20-poly1305` | `C20P`    | ChaCha20-Poly1305 (RFC 8439) | 32 bytes | 12 bytes | 16 bytes |

| Cipher        | Code      | Primitive                    | Key      | IV       |
| ------------- | --------- | ---------------------------- | -------- | -------- |
| `aes-128-ctr` | `A128CTR` | AES-CTR                      | 16 bytes | 16 bytes |
| `aes-192-ctr` | `A192CTR` | AES-CTR                      | 24 bytes | 16 bytes |
| `aes-256-ctr` | `A256CTR` | AES-CTR                      | 32 bytes | 16 bytes |
| `aes-128-cbc` | `A128CBC` | AES-CBC with PKCS #7 padding | 16 bytes | 16 bytes |
| `aes-192-cbc` | `A192CBC` | AES-CBC with PKCS #7 padding | 24 bytes | 16 bytes |
| `aes-256-cbc` | `A256CBC` | AES-CBC with PKCS #7 padding | 32 bytes | 16 bytes |

| MAC             | Code      | Primitive          | Key      | Tag      |
| --------------- | --------- | ------------------ | -------- | -------- |
| `hmac-sha1`     | `HS1`     | HMAC with SHA-1    | 20 bytes | 20 bytes |
| `hmac-sha256`   | `HS256`   | HMAC with SHA-256  | 32 bytes | 32 bytes |
| `hmac-sha384`   | `HS384`   | HMAC with SHA-384  | 48 bytes | 48 bytes |
| `hmac-sha512`   | `HS512`   | HMAC with SHA-512  | 64 bytes | 64 bytes |
| `hmac-sha3-256` | `HS3-256` | HMAC with SHA3-256 | 32 bytes | 32 bytes |
| `hmac-sha3-384` | `HS3-384` | HMAC with SHA3-384 | 48 bytes | 48 bytes |
| `hmac-sha3-512` | `HS3-512` | HMAC with SHA3-512 | 64 bytes | 64 bytes |
| `kmac128`       | `K128`    | KMAC128            | 16 bytes | 32 bytes |
| `kmac256`       | `K256`    | KMAC256            | 32 bytes | 32 bytes |

A cipher with a MAC is named `<cipher>+<mac>`, and its code is `<cipher code>.<mac code>`. So `aes-256-cbc+hmac-sha256` has the code `A256CBC.HS256`.

In AES-CTR the IV is the first counter block, and the whole block counts up as one number of 128 bits. KMAC is KMAC128 or KMAC256 of NIST SP 800-185, not the variant with an output of any length. It has an output of 256 bits and the customization string `UTF8("Fe26.3")`.

An implementation does not need every algorithm. A reader that lacks the algorithm of a ticket cannot open it. iron-webcrypto tries every key with every algorithm when a sealer is created, and reports what the runtime cannot run as `UNSUPPORTED`.

## 4. Keys

A key is a secret, a key derivation function (KDF) and an optional id. A ticket carries the id and nothing else of the key. Both sides have to be set up with the same secret and the same KDF.

**The secret** is 32 bytes or more. A secret that is text stands for `UTF8(text)`, and the 32 bytes are counted after that encoding. Text is never decoded from hex or base64.

**The KDF** turns the secret into the master key, and names the hash of the HKDF that section 6 uses.

| KDF                                                                                                                                           | Master key                                                                                                           | Hash of the HKDF |
| --------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `hkdf-<hash>`                                                                                                                                 | The secret itself.                                                                                                   | `<hash>`         |
| `pbkdf2-<hash>` with a salt, a number of iterations and a ticket KDF `hkdf-<hash2>`                                                           | 32 bytes of PBKDF2 with HMAC and `<hash>`, over the secret as the password.                                          | `<hash2>`        |
| `argon2d`, `argon2i` or `argon2id` with a salt, a memory size in kibibytes, a number of passes, a parallelism and a ticket KDF `hkdf-<hash2>` | 32 bytes of that Argon2, version 0x13, over the secret as the password, with no secret value and no associated data. | `<hash2>`        |

A hash is `sha1`, `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384` or `sha3-512`: SHA-1, the SHA-2 functions of those sizes, and the SHA-3 functions of those sizes. A salt is one byte or more, and a salt that is text stands for `UTF8(text)`. An implementation of Argon2 commonly refuses a salt under 8 bytes. iron-webcrypto reports what its runtime refuses as `UNSUPPORTED`.

With `hkdf-<hash>` the secret has to be random. HKDF does not make a guessable secret harder to guess.

A master key from PBKDF2 or Argon2, given as the secret of `hkdf-<hash2>`, is the same key: it seals the same tickets.

## 5. Associated data

The associated data of a ticket is its header and a list of parts. A part is a byte string that both sides know and the ticket does not carry. A part that is text stands for `UTF8(text)`. The list can be empty.

```text
AD = UTF8(header) || 00 || BE32(length of part 1) || part 1 || BE32(length of part 2) || part 2 ...
```

A part is shorter than 2^32 bytes. A part of no bytes still counts, as `00000000`. The zero byte and the lengths make sure that two different lists never give the same `AD`: the header has no zero byte, and every part is behind its length.

iron-webcrypto takes parts from the sealer and from the call. The parts of the sealer come first.

## 6. The key material of a ticket

Every ticket has key material of its own. It comes from the master key and the associated data, through HKDF (RFC 5869) with the hash that section 4 names:

```text
info = SHA-256(AD)
OKM  = HKDF(hash, IKM = master key, salt = empty, info = info, L bytes)
```

`info` is always the SHA-256 digest, whatever the hash of the HKDF is. The salt has no bytes.

| Algorithm           | `L`                       | The key material, in order                                |
| ------------------- | ------------------------- | --------------------------------------------------------- |
| An AEAD             | key + 12 + 32             | The key, the IV of 12 bytes, the check value of 32 bytes. |
| A cipher with a MAC | cipher key + MAC key + 16 | The cipher key, the MAC key, the IV of 16 bytes.          |

The header holds the nonce, so no two tickets share key material. The parts are in the associated data, so a ticket that is sealed with one list of parts has other keys than a ticket with another list.

## 7. Sealing

A sealer takes a key, an algorithm, the payload as bytes, the list of parts, and a lifetime in milliseconds or none.

1. With a lifetime above 0, the expiration is the clock plus the lifetime, in milliseconds, written in decimal. It has to be below 2^53. Without a lifetime the field is empty.
2. Take 24 random bytes as the nonce, and write the header.
3. Build `AD` (section 5) and derive the key material (section 6).
4. Compute the body with the construction of the algorithm.
5. The ticket is the header, a `*`, and the body in base64url.
6. A ticket that is longer than the longest ticket of the sealer is not given out.

**With an AEAD**, the body is the check value, then the ciphertext, then the tag:

```text
body = check value || AEAD-Encrypt(key, IV, plaintext = payload, associated data = AD)
```

**With a cipher and a MAC**, the body is the ciphertext, then the tag. The MAC covers the associated data, the ciphertext, and the length of the associated data in bits:

```text
C    = Encrypt(cipher key, IV, payload)
tag  = MAC(MAC key, AD || C || BE64(8 * length of AD))
body = C || tag
```

## 8. Unsealing

A reader has a list of keys and a list of algorithms that it accepts. The steps run in this order, and the first failure decides.

| Step | Check                                                                                                                                                                   | Failure        |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| 1    | The ticket is text, it is not longer than the longest ticket of the reader, and it matches the grammar of section 2.                                                    | `MALFORMED`    |
| 2    | The body is canonical base64url.                                                                                                                                        | `MALFORMED`    |
| 3    | The algorithm code is the code of an algorithm in the reader's list.                                                                                                    | `UNRECOGNIZED` |
| 4    | The key id is the id of a key in the reader's list.                                                                                                                     | `UNRECOGNIZED` |
| 5    | Build `AD` from the header of the ticket and the reader's parts, and derive the key material. Authenticate and decrypt the body with the construction of the algorithm. | `INTEGRITY`    |
| 6    | A ticket with an expiration is not expired: the expiration is greater than the clock less the tolerance.                                                                | `EXPIRED`      |
| 7    | Decode the payload (section 9).                                                                                                                                         | `DECODE`       |

**With an AEAD**, the reader compares the first 32 bytes of the body with the check value, in constant time. If they differ, the ticket fails, and nothing is decrypted. If they are equal, the reader decrypts the rest with the key, the IV and `AD`.

**With a cipher and a MAC**, the last bytes of the body are the tag. The reader verifies the tag over `AD`, the ciphertext and the length, in constant time, and decrypts only after that.

- Step 5 has one failure for everything: a body that is too short, a check value or a tag that does not match, padding that is wrong, and a fault of the cryptographic library. A reader cannot tell them apart from outside, and that is on purpose.
- The clock is compared only for a ticket that has authenticated. So `EXPIRED` means a genuine ticket that is out of date, and nobody reads the reader's clock by sending altered tickets.
- The tolerance is 60,000 milliseconds in iron-webcrypto unless the sealer is set up otherwise. It makes room for two clocks that differ.
- The expiration is not checked against 2^53. A ticket whose expiration is larger authenticates only if a sealer wrote it, and section 7 does not write one.
- A ticket was sealed with a certain key and algorithm exactly when it starts with `Fe26.3*<key id>*<algorithm code>*`. For a ticket that has unsealed, this comparison tells whether it is due to be sealed again after a rotation.

## 9. The payload

The format seals bytes. What the bytes mean is up to the two sides.

Unless it is given another codec, iron-webcrypto seals a value as `UTF8` of its JSON text (RFC 8259), with no white space between the tokens. It refuses a value that JSON text cannot hold as it is, such as a number that is not finite or a date, and it leaves out a property that has no value. On the way back it accepts well-formed UTF-8 only, and it does not skip a byte-order mark, so a payload that starts with one fails as `DECODE`.

## 10. Fe26.2

Fe26.2 is the format of `@hapi/iron`. A ticket is eight fields that are joined by `*`:

```text
Fe26.2*<id>*<encryption salt>*<IV>*<ciphertext>*<expiration>*<integrity salt>*<HMAC>
```

| Field           | Form                                                                                            | Meaning                                                                                                                                                               |
| --------------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prefix          | `Fe26.2`                                                                                        | The format.                                                                                                                                                           |
| Id              | A sealer writes characters of `A-Z a-z 0-9 _`, or nothing. A reader takes any text without `*`. | Which password sealed the ticket.                                                                                                                                     |
| Encryption salt | Text, or empty                                                                                  | The salt of the encryption key. A sealer writes random bytes in lowercase hex, 32 bytes unless it is set up otherwise. Empty when the encryption key is a key buffer. |
| IV              | base64url                                                                                       | 16 random bytes.                                                                                                                                                      |
| Ciphertext      | base64url                                                                                       | The encrypted payload.                                                                                                                                                |
| Expiration      | Empty, or digits `0-9`, the first of them not `0`                                               | Milliseconds since 1970-01-01T00:00:00Z.                                                                                                                              |
| Integrity salt  | Text, or empty                                                                                  | The salt of the integrity key, written like the encryption salt. Empty when the integrity key is a key buffer.                                                        |
| HMAC            | Canonical base64url of 32 bytes                                                                 | The HMAC over the first six fields.                                                                                                                                   |

**Keys.** Sealing has two steps, encryption and integrity, and each step has a password. A password is text or a key buffer.

- Text is stretched with PBKDF2 with HMAC and SHA-1. The password is `UTF8(text)`. The salt is `UTF8` of the salt field as it stands in the ticket. An empty field gives a salt of no bytes. The number of iterations is a setting of each step, 1 unless it is set otherwise. The key has 32 bytes for `aes-256-cbc` and for the HMAC, and 16 bytes for `aes-128-ctr`.
- A key buffer is the key itself, and the salt field of its step plays no part. For encryption it has exactly the size of the key. For integrity it has 32 bytes or more.

Fe26.2 has no rule about well-formed text. A surrogate that stands alone in a password is encoded as U+FFFD.

iron-webcrypto and `@hapi/iron` refuse a text password that is shorter than a setting, 32 UTF-16 code units unless it is set otherwise. A password that a reader cannot use is a mistake in the reader's setup and not a failure of the ticket. iron-webcrypto reports it after step 4 of the table, before it looks at the HMAC.

**Encryption** is `aes-256-cbc`, which is AES-CBC with PKCS #7 padding, or `aes-128-ctr`, which is AES-CTR with the IV as the first counter block of 128 bits. The plaintext is `UTF8` of the payload text, which is JSON unless the two sides agree on something else.

**Integrity** is HMAC with SHA-256 over the text of the first six fields with their separators:

```text
base   = "Fe26.2*" || id || "*" || encryption salt || "*" || IV || "*" || ciphertext || "*" || expiration
HMAC   = HMAC-SHA-256(integrity key, UTF8(base))
ticket = base || "*" || integrity salt || "*" || base64url(HMAC)
```

**Sealing.** The clock is the system clock plus an offset in milliseconds, rounded down. With a lifetime above 0, the expiration is the clock plus the lifetime. The sealer takes fresh random salts and a fresh random IV for every ticket.

**Unsealing.** The steps run in this order. The last column has the message of iron-webcrypto, which is the message of `@hapi/iron` where that has one, and the code.

| Step | Check                                                                                                                                                                                                                                                   | Failure                                                                                 |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| 1    | The ticket is text and has eight fields when it is split at every `*`.                                                                                                                                                                                  | `Incorrect number of sealed components`, `MALFORMED`                                    |
| 2    | The prefix is `Fe26.2`.                                                                                                                                                                                                                                 | `Wrong mac prefix`, `MALFORMED`                                                         |
| 3    | The expiration is empty, or digits of which the first is not `0`.                                                                                                                                                                                       | `Invalid expiration`, `MALFORMED`                                                       |
| 4    | The reader has a password for the id. A reader that holds one password uses it for every id. A reader that holds a set of passwords by id takes the entry of the id, and the entry `default` for a ticket without an id.                                | `Cannot find password: <id>`, with `default` for a ticket without an id, `UNRECOGNIZED` |
| 5    | The HMAC field is canonical base64url of 32 bytes. If the integrity password is a key buffer, the integrity salt is empty. The HMAC of `base`, rebuilt from the text of the ticket's own first six fields, equals the field, compared in constant time. | `Bad hmac value`, `INTEGRITY`                                                           |
| 6    | A ticket with an expiration is not expired: the expiration is greater than the clock less the tolerance.                                                                                                                                                | `Expired seal`, `EXPIRED`                                                               |
| 7    | Derive the encryption key with the salt in the ticket, decode the IV and the ciphertext, and decrypt.                                                                                                                                                   | `Bad encrypted value`, `INTEGRITY`                                                      |
| 8    | The plaintext is well-formed UTF-8, with a byte-order mark left in place, and the payload text parses.                                                                                                                                                  | `Failed parsing sealed object JSON`, `DECODE`                                           |

- Nothing on the encryption side happens before the HMAC has verified.
- The clock is the one of sealing. The tolerance is a setting in seconds, 60 unless it is set otherwise. It can have a fraction and can be negative. The comparison is made in double-precision numbers, so an expiration of more than 16 digits loses precision, and one far beyond that never expires.
- A reader takes an IV and a ciphertext in canonical base64url. What else it takes is not fixed. iron-webcrypto takes unused bits that are set in the last character. Where the runtime has a base64 decoder of its own, it also takes white space and the right padding. Both fields are under the HMAC as text, so only a holder of the integrity key can spell them another way. An IV that is not 16 bytes fails in step 7.
- The id is not checked against its form. It is under the HMAC, and it only selects the password.
- Fe26.2 has no longest ticket.

**Where iron-webcrypto is stricter than `@hapi/iron`.** It checks the HMAC before the expiration. It asks for a canonical HMAC field, an empty integrity salt with a key buffer, and an expiration that does not start with `0`. It refuses a key buffer for encryption that is longer than the key, and plaintext that is not UTF-8.

## 11. Security considerations

**What a ticket protects.** Without the key, nobody reads the payload, and nobody makes or changes a ticket that unseals. A ticket does not hide its key id, its algorithm, its expiration or the length of its payload. The length is exact with an AEAD or AES-CTR, and exact to 16 bytes with AES-CBC. A ticket is a bearer token. Whoever holds it can present it until it expires, as often as they like.

**One key for one ticket.** The key material of a ticket depends on 24 random bytes. So the limits on how much one key can encrypt do not add up over tickets. A key is rotated because it can have leaked, not because it was used often. Two of `q` tickets under one master key share a nonce with a probability of about `q^2 / 2^193`.

**Associated data.** The parts are in the key derivation and in what the algorithm authenticates. A ticket sealed with one list of parts fails with another, before anything is decrypted.

**Commitment.** AES-GCM, AES-OCB and ChaCha20-Poly1305 do not commit to their key: with two keys of their choice, someone can build one ciphertext that both keys accept (RFC 9771, section 4.3.3). The check value closes that gap. It is 32 bytes of the same HKDF output as the key, and a body is accepted only when it starts with the check value of the reader's own key material. Two unrelated keys share a check value with a probability of 2^-256. Someone who chooses both keys needs about 2^128 derivations to find two that share one, when the hash of the HKDF has 256 bits or more. A cipher with a MAC commits through the MAC.

**Weaker choices.** With `hkdf-sha1` no key has more than 160 bits of strength, and the cost of finding two keys that share a check value falls with it. SHA-1 is in the list for systems that have to use it.

**Passwords.** PBKDF2 and Argon2 run once for a sealer and not for every ticket, so their cost can be high. HMAC, and so PBKDF2, takes some different passwords as one key. A password and the same password followed by a zero byte are such a pair. A password that is longer than the block of the hash, and the hash of that password, are another. Such a pair opens each other's tickets. HKDF and Argon2 have no such pairs.

**Errors and timing.** `MALFORMED` and `UNRECOGNIZED` are decided before authentication. Anyone can cause them, and they tell which key ids and algorithms a reader lists. `INTEGRITY` is the same for a forged ticket, a wrong key, other parts and a failing cryptographic library, and it carries no detail. A wrong check value returns before the decryption runs, so it fails faster than a wrong tag. Reaching the tag check takes the key material, and with the key material a ticket can be forged outright, so the difference tells nothing. iron-webcrypto compares the check value in constant time itself. It leaves the verification of a MAC and of an AEAD's tag to the cryptographic library.

**Fe26.2.** The format has no associated data. With the default of one PBKDF2 iteration, a text password has to be random. PBKDF2 runs for every ticket, twice. The HMAC covers the ciphertext and not the encryption key. One key buffer for both steps makes one key serve two purposes. Use Fe26.2 for the tickets that exist, and Fe26.3 for new ones.

**Review.** Fe26.3 has not had an independent security review.

## 12. Test vectors

The values are in hex unless they are text. Each ticket is a row of the fixtures of the repository, and anyone can make it again from the inputs.

**An AEAD.** `aes-256-gcm`, a key without an id, no parts, no expiration.

```text
secret            000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
KDF               hkdf-sha256
payload           {"hello":"world"}
nonce             a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7
header            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3
AD                466532362e332a2a4132353647434d2a2a6f4b47696f36536c7071656f71617172724b32757237437873724f307462613300
info              6f2c9f0baee8c2add12ca4620436a6e95b7bb90e6c2ca5477106c7b86e9057a2
key               38f0d3f8e8706b46a7ee47ba6cf350d8cae847ebba99a89f760c511f7698d5ee
IV                55049e9bec3793f8a32a76fd
check value       cbc3e17318ae8ccca11cdbc3a00d48d08e4a4edca6176a061176b8375be52ee0
ciphertext, tag   10d88724d43eaae71a3ffe1eb1c95af3c4ac67e25d3ff611f6fb7b3c1d4cfd919b
ticket            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*y8PhcxiujMyhHNvDoA1I0I5KTtymF2oGEXa4N1vlLuAQ2Ick1D6q5xo__h6xyVrzxKxn4l0_9hH2-3s8HUz9kZs
```

**A cipher with a MAC.** `aes-256-cbc+hmac-sha256`, the key id `k1`, one part `session`, an expiration. The secret, the KDF, the payload and the nonce are those of the first vector.

```text
header            Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3
AD                466532362e332a6b312a413235364342432e48533235362a313736373232393230303030302a6f4b47696f36536c7071656f71617172724b32757237437873724f3074626133000000000773657373696f6e
info              3296b8ee97e78baed040c59a2a50687dd141b54839bd943f0dfc4bfcdd858398
cipher key        50c8e87aee459251082624b387221d790ca23e75ebaedd4c49f3a70189dd89b8
MAC key           f79ea05445c3b5fb65210bac92449b778b30be65d734f075e6a3ecdc745924e0
IV                bae4019c95d2a078e117ec740e4b22d3
ciphertext        02e4d61d026b9475f0109a3750bcae6be668f477f0d445bac3ad5cfdc357407d
length of AD      0000000000000290
tag               af72c71cb988fb05cc2da41b835a53431e033fa5604845f320696fbcbb37443b
ticket            Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*AuTWHQJrlHXwEJo3ULyua-Zo9Hfw1EW6w61c_cNXQH2vcsccuYj7BcwtpBuDWlNDHgM_pWBIRfMgaW-8uzdEOw
```

**A passphrase.** `pbkdf2-sha256` with 1,000 iterations and the ticket KDF `hkdf-sha256`, then `aes-256-gcm` as in the first vector. The header, `AD` and `info` are those of the first vector.

```text
secret            correct horse battery staple and more
salt              f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
master key        4d2138a7310351031a21a111bb2d489d66eb0ef87bf3591ebd0f45fc5775683c
key               21b577704e0dfba53f000a48b5143bf5c0ff62440711c90f93512e91a1259032
IV                a9a6408e52263e849cbfb996
check value       a4bc9b7f4a1140239fbcba6f3aa154f084f63f0b4b24d1a82ed8f400b5f1ae38
ciphertext, tag   987b9bd6c70e1c5d01b845fe8d71301796d5ee7049d08b25eadbad62b4b86e3332
ticket            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*pLybf0oRQCOfvLpvOqFU8IT2PwtLJNGoLtj0ALXxrjiYe5vWxw4cXQG4Rf6NcTAXltXucEnQiyXq261itLhuMzI
```

**Fe26.2 with a text password.** Sealed by `@hapi/iron` 7.0.1 with its defaults: `aes-256-cbc` and one iteration.

```text
password          some_not_random_password_that_is_also_long_enough
encryption salt   2063f5ffce53fd0077b237c7faca2a3ab02f656fd95848ca22016488adbd119d
encryption key    40f670cae32c4d4670587a02a0401fd33ae221b020b87fdb5026499ca1a14bd3
IV                7c43d41c565328bc07847ac54cce6b32
ciphertext        921201b07d5970b942252f1aef124fff86e0d4b5d370d96447aef8ead2f1d34cbbee2b56b4bebe38b30cdef637e12088
integrity salt    3327526e2f4fb5e33a73abb0af7fa07e54f4da3d5e7e619ade44ded17d772894
integrity key     e8404033ca38667418c09b6e324c56d4fd5db1fbec7106202bd75b3eda790ce1
HMAC              446260594221ece48806884a5842f7522fc86a9064cbaf7fb5e12c816037a3ea
payload           {"a":1,"b":2,"c":[3,4,5],"d":{"e":"f"}}
ticket            Fe26.2**2063f5ffce53fd0077b237c7faca2a3ab02f656fd95848ca22016488adbd119d*fEPUHFZTKLwHhHrFTM5rMg*khIBsH1ZcLlCJS8a7xJP_4bg1LXTcNlkR6746tLx00y77itWtL6-OLMM3vY34SCI**3327526e2f4fb5e33a73abb0af7fa07e54f4da3d5e7e619ade44ded17d772894*RGJgWUIh7OSIBohKWEL3Ui_IapBky69_teEsgWA3o-o
```

**Fe26.2 with a key buffer.** Sealed by `@hapi/iron` 7.0.1. One key buffer of 32 bytes serves both steps, so both salts are empty.

```text
key buffer        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
IV                d59522c1e857e8152c12e5a716605ea3
ciphertext        e6fcc76efae5c267ae6862ccf0ef80c806970c01cde443de4769cb71f679fa0145bfb59f6e35eb97ec6887496c67d397
HMAC              2f5b3fc13bf777a90bf1c30e7765b76905897a773f701b4eff91ead71a9d34a1
payload           {"a":1,"b":2,"c":[3,4,5],"d":{"e":"f"}}
ticket            Fe26.2***1ZUiwehX6BUsEuWnFmBeow*5vzHbvrlwmeuaGLM8O-AyAaXDAHN5EPeR2nLcfZ5-gFFv7WfbjXrl-xoh0lsZ9OX***L1s_wTv3d6kL8cMOd2W3aQWJenc_cBtO_5Hq1xqdNKE
```

**The other tickets.** `tests/fixtures/fe26.3.json` has 29 tickets and `tests/fixtures/fe26.2.json` has 15.

| File                             | A row holds                                                                                                                                                                                                                                                                                                                                                | Where the tickets come from                                      |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| `fe26.3.json`, the first 22 rows | The algorithm, the key, the parts as `aad` (one text stands for a list of one part), the clock as `now`, the ticket and the value. The nonce is `a0` to `b7`. The lifetime is the expiration less `now`.                                                                                                                                                   | Computed outside the package, with PyCryptodome and argon2-cffi. |
| `fe26.3.json`, the last 7 rows   | The algorithm, the key with the id `kat`, the ticket and the payload in hex. The nonce is in the ticket. They cover an empty payload and the padding of AES-CBC.                                                                                                                                                                                           | The same.                                                        |
| `fe26.2.json`                    | Who sealed the ticket, the password, what a reader has to set otherwise than the defaults as `options`, the ticket and the value. The password is text, a key buffer, or a set by id whose entry can have one password for each step. Two rows have a clock as `now`, one hour before their expiration. One row has an expiration above 2^53 and no clock. | 9 sealed by `@hapi/iron` 7.0.1, 6 by iron-webcrypto 2.0.0.       |

In both files, `{ "hex": "..." }` stands for bytes.

## 13. References

- RFC 4648, The Base16, Base32, and Base64 Data Encodings.
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
- RFC 8018, PKCS #5: Password-Based Cryptography Specification Version 2.1, for PBKDF2.
- RFC 9106, Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.
- RFC 7518, JSON Web Algorithms, section 5.2.2.1, for the input of the MAC.
- RFC 9771, Properties of AEAD Algorithms, section 4.3.3, for commitment.
- NIST SP 800-38A for AES-CBC and AES-CTR, and NIST SP 800-38D for AES-GCM.
- RFC 7253 for AES-OCB, and RFC 8439 for ChaCha20-Poly1305.
- FIPS 198-1 for HMAC, FIPS 180-4 for SHA-1 and SHA-2, FIPS 202 for SHA-3, and NIST SP 800-185 for KMAC.
- RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format.
