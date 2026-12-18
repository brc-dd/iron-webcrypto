# Iron Ticket Format Specification (`Fe26.3` and `Fe26.2`)

This document formally specifies the **Fe26.3** authenticated encryption ticket format and documents the interoperable legacy **Fe26.2** format originally defined by `@hapi/iron`.

This specification is language-agnostic. Any two conformant implementations holding the same key configuration, algorithm set, and associated data MUST interoperate on sealing and unsealing.

## 1. Terminology and Conventions

- **Notation:**
  - `a || b` denotes byte-string concatenation of `a` followed by `b`.
  - `BE32(n)` and `BE64(n)` denote the unsigned integer `n` encoded in 4 and 8 bytes, respectively, in big-endian byte order.
  - `UTF8(s)` denotes the UTF-8 byte sequence of Unicode string `s`.
  - `len(x)` denotes the length of byte string `x` in bytes.
  - Raw byte literals are written in lowercase hexadecimal.
- **Unicode well-formedness:** In `Fe26.3`, every string input contributing to secrets, salts, or associated data MUST be well-formed Unicode (containing no unpaired UTF-16 surrogates).
- **Base64url:** Defined by [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5) without padding (`=`). A base64url string `s` is **canonical** if and only if decoding `s` succeeds and re-encoding the resulting bytes as unpadded base64url produces `s` verbatim (meaning all characters belong to `[A-Za-z0-9_-]`, `len(s) mod 4 != 1`, and all trailing unused bits in the final character are zero).
- **Error identifiers:** Abstract failure conditions are denoted by symbolic names (`MALFORMED`, `UNRECOGNIZED`, `INTEGRITY`, `EXPIRED`, `DECODE`, `ENCODE`, `UNSUPPORTED`). Implementations map these to idiomatic errors.
- **Length measurement:** Ticket length limits are measured in characters (ASCII code points / bytes for any syntactically valid ticket).

## 2. `Fe26.3` Wire Format

An `Fe26.3` ticket consists of six fields delimited by `*` (`0x2A`):

```text
Fe26.3*<key-id>*<alg-code>*<expiration>*<nonce>*<body>
```

Example:

```text
Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*2yO6twiUSuAEpUmdDM5dbob4Cyzxk24RwTu3PLHgqkvFgFTJ3l8gkVFD0uHmjFAFQRtJDhusKvIBMf3pI9nQRg
```

| Index | Field          | Grammar / Constraints                                                         | Semantics                                                                        |
| ----- | -------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| 0     | Prefix         | Literal `Fe26.3`                                                              | Protocol version identifier.                                                     |
| 1     | `<key-id>`     | `[A-Za-z0-9_-]{0,32}`                                                         | Case-sensitive identifier of the sealing key; empty for an unnamed key.          |
| 2     | `<alg-code>`   | `[A-Za-z0-9._-]+`                                                             | Wire code of the cipher suite (Section 3).                                       |
| 3     | `<expiration>` | Empty, or `[1-9][0-9]{0,15}` with integer value `< 2^53` (`9007199254740992`) | Expiration timestamp in milliseconds since `1970-01-01T00:00:00Z`; empty = none. |
| 4     | `<nonce>`      | `[A-Za-z0-9_-]{32}`                                                           | Unpadded base64url encoding of 24 random bytes (192 bits; always canonical).     |
| 5     | `<body>`       | Non-empty canonical base64url (`[A-Za-z0-9_-]+`)                              | Construction-specific encrypted and authenticated body (Section 7).              |

- The **header** is the exact substring preceding the final `*` (fields 0 through 4 with their delimiters).
- Every valid `Fe26.3` ticket uses exclusively the character set `[A-Za-z0-9._-*]`.
- Implementations SHOULD enforce a configurable maximum ticket length (default: `65,536` characters) on both sealing and unsealing.
- **Uniqueness:** Because the header is authenticated as exact UTF-8 text and `<body>` MUST be canonical base64url, each sealed ticket has exactly one valid textual representation.

## 3. Algorithms

`Fe26.3` defines 61 cipher suites: 7 AEAD algorithms and 54 Encrypt-then-MAC (EtM) combinations (6 ciphers × 9 MACs). Implementations MAY support a subset of suites and MUST reject unsupported configurations.

### 3.1 AEAD Algorithms

All AEAD algorithms use a 12-byte IV (nonce) and a 16-byte (128-bit) authentication tag.

| Name                | Wire Code | Primitive                     | Key Length | IV Length | Tag Length |
| ------------------- | --------- | ----------------------------- | ---------- | --------- | ---------- |
| `aes-128-gcm`       | `A128GCM` | AES-128-GCM (NIST SP 800-38D) | 16 bytes   | 12 bytes  | 16 bytes   |
| `aes-192-gcm`       | `A192GCM` | AES-192-GCM (NIST SP 800-38D) | 24 bytes   | 12 bytes  | 16 bytes   |
| `aes-256-gcm`       | `A256GCM` | AES-256-GCM (NIST SP 800-38D) | 32 bytes   | 12 bytes  | 16 bytes   |
| `aes-128-ocb`       | `A128OCB` | AES-128-OCB (RFC 7253)        | 16 bytes   | 12 bytes  | 16 bytes   |
| `aes-192-ocb`       | `A192OCB` | AES-192-OCB (RFC 7253)        | 24 bytes   | 12 bytes  | 16 bytes   |
| `aes-256-ocb`       | `A256OCB` | AES-256-OCB (RFC 7253)        | 32 bytes   | 12 bytes  | 16 bytes   |
| `chacha20-poly1305` | `C20P`    | ChaCha20-Poly1305 (RFC 8439)  | 32 bytes   | 12 bytes  | 16 bytes   |

### 3.2 Encrypt-then-MAC Ciphers and MACs

An Encrypt-then-MAC suite is named `<cipher>+<mac>` and encoded on the wire as `<cipher-code>.<mac-code>` (for example, `aes-256-cbc+hmac-sha256` -> `A256CBC.HS256`).

| Cipher        | Wire Code | Primitive                                          | Key Length | IV Length |
| ------------- | --------- | -------------------------------------------------- | ---------- | --------- |
| `aes-128-ctr` | `A128CTR` | AES-128-CTR (NIST SP 800-38A, 128-bit counter)     | 16 bytes   | 16 bytes  |
| `aes-192-ctr` | `A192CTR` | AES-192-CTR (NIST SP 800-38A, 128-bit counter)     | 24 bytes   | 16 bytes  |
| `aes-256-ctr` | `A256CTR` | AES-256-CTR (NIST SP 800-38A, 128-bit counter)     | 32 bytes   | 16 bytes  |
| `aes-128-cbc` | `A128CBC` | AES-128-CBC with PKCS #7 padding (NIST SP 800-38A) | 16 bytes   | 16 bytes  |
| `aes-192-cbc` | `A192CBC` | AES-192-CBC with PKCS #7 padding (NIST SP 800-38A) | 24 bytes   | 16 bytes  |
| `aes-256-cbc` | `A256CBC` | AES-256-CBC with PKCS #7 padding (NIST SP 800-38A) | 32 bytes   | 16 bytes  |

| MAC             | Wire Code | Primitive                                                  | Key Length | Tag Length |
| --------------- | --------- | ---------------------------------------------------------- | ---------- | ---------- |
| `hmac-sha1`     | `HS1`     | HMAC-SHA-1 (FIPS 198-1, FIPS 180-4)                        | 20 bytes   | 20 bytes   |
| `hmac-sha256`   | `HS256`   | HMAC-SHA-256 (FIPS 198-1, FIPS 180-4)                      | 32 bytes   | 32 bytes   |
| `hmac-sha384`   | `HS384`   | HMAC-SHA-384 (FIPS 198-1, FIPS 180-4)                      | 48 bytes   | 48 bytes   |
| `hmac-sha512`   | `HS512`   | HMAC-SHA-512 (FIPS 198-1, FIPS 180-4)                      | 64 bytes   | 64 bytes   |
| `hmac-sha3-256` | `HS3-256` | HMAC-SHA3-256 (FIPS 198-1, FIPS 202)                       | 32 bytes   | 32 bytes   |
| `hmac-sha3-384` | `HS3-384` | HMAC-SHA3-384 (FIPS 198-1, FIPS 202)                       | 48 bytes   | 48 bytes   |
| `hmac-sha3-512` | `HS3-512` | HMAC-SHA3-512 (FIPS 198-1, FIPS 202)                       | 64 bytes   | 64 bytes   |
| `kmac128`       | `K128`    | KMAC128 (NIST SP 800-185, `L = 256`, `S = UTF8("Fe26.3")`) | 16 bytes   | 32 bytes   |
| `kmac256`       | `K256`    | KMAC256 (NIST SP 800-185, `L = 256`, `S = UTF8("Fe26.3")`) | 32 bytes   | 32 bytes   |

- In AES-CTR, the 16-byte IV initializes the full 128-bit big-endian counter block, which increments modulo `2^128` per block.
- KMAC MUST use the fixed-output KMAC128/KMAC256 variant (not KMACXOF) with 256-bit output (`L = 256`) and customization string `UTF8("Fe26.3")`.

## 4. Keys and Master Key Derivation

A key configuration comprises an optional `<key-id>`, a secret byte string `S` (`len(S) >= 32`), and a KDF specification. If the secret is supplied as text, `S = UTF8(text)` with no normalization and no hex/base64 decoding.

The KDF derives a **master key** `MK` and selects the hash `H_ticket` used for per-ticket HKDF (Section 6). Permitted hash identifiers are `sha1`, `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, and `sha3-512`.

| KDF Configuration                                                                                                                                                                         | Master Key `MK`                                                                                                                                | Ticket HKDF Hash |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `hkdf-<hash>`                                                                                                                                                                             | `MK = S`                                                                                                                                       | `<hash>`         |
| `pbkdf2-<hash>` with `salt` (`len >= 1`), `iterations` (`1..2^32 - 1`), `ticketKdf = hkdf-<h2>`                                                                                           | `MK = PBKDF2-HMAC-<hash>(password = S, salt, iterations, dkLen = 32)` (RFC 8018 §5.2)                                                          | `<h2>`           |
| `argon2d` / `argon2i` / `argon2id` with `salt` (`len >= 8`), `memory` (`8 * parallelism..2^32 - 1` KiB), `passes` (`1..2^32 - 1`), `parallelism` (`1..2^24 - 1`), `ticketKdf = hkdf-<h2>` | `MK = Argon2(variant, version = 0x13, P = S, S = salt, m = memory, t = passes, p = parallelism, K = empty, X = empty, T = 32)` (RFC 9106 §3.1) | `<h2>`           |

A 32-byte `MK` derived by PBKDF2 or Argon2 is cryptographically equivalent to configuring `MK` directly with `hkdf-<h2>`.

## 5. Associated Data Framing

Associated data binds the ticket header and an ordered sequence of zero or more external AAD byte strings `[P_1, P_2, ..., P_k]` (each with `len(P_i) < 2^32`):

```text
AD = UTF8(header) || 0x00 || BE32(len(P_1)) || P_1 || BE32(len(P_2)) || P_2 || ... || BE32(len(P_k)) || P_k
```

Because `header` consists exclusively of printable ASCII characters (never containing `0x00`) and each external part is length-prefixed with a 4-byte unsigned big-endian integer, the encoding is injective: no two distinct `(header, [P_1, ..., P_k])` tuples produce the same `AD`. An empty part `P_i = ""` encodes as `00000000` and is distinct from omitting the part.

## 6. Per-Ticket Key Derivation

Each ticket derives fresh keying material `OKM` via HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) using `H_ticket`, `MK` as input keying material (`IKM`), the 24-byte raw ticket `nonce` as `salt` (RFC 5869 §3.1), and the SHA-256 digest of `AD` as `info`:

```text
info = SHA-256(AD)
OKM  = HKDF(H_ticket, IKM = MK, salt = nonce, info = info, L)
```

`info` always uses `SHA-256` (32 bytes) regardless of `H_ticket`, ensuring bounded `info` length across cryptographic libraries that restrict HKDF `info` size.

| Construction     | Total Length `L`                | Key Material Partition (in byte order)                                    |
| ---------------- | ------------------------------- | ------------------------------------------------------------------------- |
| AEAD             | `keyLen + 12 + 32`              | `key` (`keyLen`) \|\| `iv` (`12`) \|\| `check` (`32`)                     |
| Encrypt-then-MAC | `cipherKeyLen + macKeyLen + 16` | `cipherKey` (`cipherKeyLen`) \|\| `macKey` (`macKeyLen`) \|\| `iv` (`16`) |

## 7. Sealing Procedure (`Fe26.3`)

Inputs: primary key `(keyId, MK, H_ticket)`, primary suite, payload byte string `M`, external AAD parts `[P_1, ..., P_k]`, lifetime `ttl >= 0`, clock `now`, and `maxLength`.

1. If `ttl > 0`, compute `expiresAt = now + ttl`. Reject if `expiresAt >= 2^53`; otherwise set `expiration` to the base-10 string of `expiresAt`. If `ttl == 0`, set `expiration = ""`.
2. Compute the exact resulting ticket length from `header` length and construction body length. If it exceeds `maxLength`, reject with `ENCODE`.
3. Sample 24 cryptographically secure random bytes as `nonce` and form:
   ```text
   header = "Fe26.3*" || keyId || "*" || algCode || "*" || expiration || "*" || base64url(nonce)
   ```
4. Construct `AD` (Section 5) and derive `OKM` (Section 6).
5. Compute `body`:
   - **AEAD:**
     ```text
     body = check || AEAD-Encrypt(key, iv, plaintext = M, aad = AD)
     ```
     where `AEAD-Encrypt` outputs `ciphertext || tag` (16-byte tag).
   - **Encrypt-then-MAC:**
     ```text
     C    = Cipher-Encrypt(cipherKey, iv, M)
     tag  = MAC(macKey, AD || C || BE64(8 * len(AD)))
     body = C || tag
     ```
     (MAC framing follows [RFC 7518 §5.2.2.1](https://www.rfc-editor.org/rfc/rfc7518#section-5.2.2.1)).
6. Output `header || "*" || base64url(body)`.

## 8. Unsealing Procedure (`Fe26.3`)

Inputs: candidate `ticket`, configured suites, configured keys, external AAD parts `[P_1, ..., P_k]`, clock `now`, `clockTolerance >= 0`, and `maxLength`.

Checks MUST execute in the following strict precedence order; the first failure terminates processing:

| Step | Verification                                                                                                     | Error Code     |
| ---- | ---------------------------------------------------------------------------------------------------------------- | -------------- |
| 1    | `ticket` is a string, `len(ticket) <= maxLength`, matches Section 2 grammar, and `expiration < 2^53` if present. | `MALFORMED`    |
| 2    | `<body>` decodes as canonical base64url.                                                                         | `MALFORMED`    |
| 3    | `<alg-code>` matches a configured suite.                                                                         | `UNRECOGNIZED` |
| 4    | `<key-id>` matches a configured key.                                                                             | `UNRECOGNIZED` |
| 5    | Decode 24-byte `nonce`, build `AD`, derive `OKM`, authenticate and decrypt `body` (below).                       | `INTEGRITY`    |
| 6    | If `expiration` is non-empty, verify `Number(expiration) > now - clockTolerance`.                                | `EXPIRED`      |
| 7    | Decode payload bytes `M` according to application/codec semantics (Section 9).                                   | `DECODE`       |

Step 5 construction details:

- **AEAD:** Verify `len(body) >= 48` (32-byte check value + 16-byte tag) and compare `body[0..32]` to `check` in constant time. If unequal, fail with `INTEGRITY` without decrypting. Otherwise run `AEAD-Decrypt(key, iv, body[32..], AD)`.
- **Encrypt-then-MAC:** Verify `len(body) >= tagLen`, split `C = body[0..len-tagLen]` and `tag = body[len-tagLen..]`, verify `MAC(macKey, AD || C || BE64(8 * len(AD))) == tag` in constant time, and only then run `Cipher-Decrypt(cipherKey, iv, C)`.
- Any cryptographic, length, check-value, tag, or padding error in Step 5 MUST collapse to the single error `INTEGRITY` with no diagnostic detail.

**Rotation detection:** Given an authentic ticket, it was sealed with a specific `(keyId, algCode)` pair if and only if it begins with `Fe26.3*<keyId>*<algCode>*`.

## 9. Payload Semantics

`Fe26.3` treats the payload as an opaque byte sequence. Applications agree on payload encoding (e.g., UTF-8 compact JSON per [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259), CBOR, or Protobuf). When using UTF-8 JSON, decoders SHOULD enforce strict UTF-8 without stripping a leading BOM (`0xEF 0xBB 0xBF`).

## 10. Legacy `Fe26.2` Format

`Fe26.2` is the legacy ticket format defined by `@hapi/iron`. A ticket consists of eight `*`-delimited fields:

```text
Fe26.2*<id>*<enc-salt>*<iv>*<ciphertext>*<expiration>*<mac-salt>*<hmac>
```

| Index | Field          | Form                                                                                       |
| ----- | -------------- | ------------------------------------------------------------------------------------------ |
| 0     | Prefix         | Literal `Fe26.2`                                                                           |
| 1     | `<id>`         | Sealed as `[A-Za-z0-9_]*`; unsealing accepts any string without `*`.                       |
| 2     | `<enc-salt>`   | Lowercase hex random bytes (default 256 bits) for string passwords; empty for key buffers. |
| 3     | `<iv>`         | Unpadded base64url of 16 random bytes.                                                     |
| 4     | `<ciphertext>` | Unpadded base64url of encrypted payload.                                                   |
| 5     | `<expiration>` | Empty, or `[1-9][0-9]*` (Unix epoch milliseconds).                                         |
| 6     | `<mac-salt>`   | Lowercase hex random bytes (default 256 bits) for string passwords; empty for key buffers. |
| 7     | `<hmac>`       | Canonical unpadded base64url of 32-byte HMAC-SHA-256 tag.                                  |

### 10.1 Cryptography (`Fe26.2`)

- **Key derivation:** Encryption and integrity steps each take a string password or a raw key buffer:
  - String password: `PBKDF2-HMAC-SHA1(UTF8(password), UTF8(salt), iterations, keyLen)`.
  - Raw key buffer: used directly without PBKDF2. Encryption buffers MUST equal exact cipher key length (32 bytes for `aes-256-cbc`, 16 bytes for `aes-128-ctr`). Integrity buffers MUST be at least 32 bytes.
- **Encryption:** `aes-256-cbc` (PKCS #7 padding) or `aes-128-ctr` (128-bit counter) over `UTF8(payloadText)`.
- **Integrity:**
  ```text
  base   = "Fe26.2*" || id || "*" || enc-salt || "*" || iv || "*" || ciphertext || "*" || expiration
  hmac   = HMAC-SHA-256(integrityKey, UTF8(base))
  ticket = base || "*" || mac-salt || "*" || base64url(hmac)
  ```

### 10.2 Unsealing Order (`Fe26.2`)

1. Split on `*`; require 8 fields (`MALFORMED`: `Incorrect number of sealed components`).
2. Verify prefix is `Fe26.2` (`MALFORMED`: `Wrong mac prefix`).
3. Verify `<expiration>` is empty or matches `^[1-9][0-9]*$` (`MALFORMED`: `Invalid expiration`).
4. Resolve password for `<id>` (using `default` when `<id>` is empty in a password map) (`UNRECOGNIZED`: `Cannot find password: <id|default>`).
5. Require canonical base64url `<hmac>`, require `<mac-salt> == ""` when the integrity password is a raw key buffer (since `<mac-salt>` is outside `base`), and verify `HMAC-SHA-256(integrityKey, UTF8(base))` in constant time (`INTEGRITY`: `Bad hmac value`).
6. If `<expiration>` is non-empty, verify `Number(expiration) > now - timestampSkewSec * 1000` (`EXPIRED`: `Expired seal`).
7. Derive encryption key from `<enc-salt>`, decode `<iv>` and `<ciphertext>` (unpadded base64url), and decrypt (`INTEGRITY`: `Bad encrypted value`).
8. Decode plaintext as strict UTF-8 (preserving any leading BOM) and parse payload (`DECODE`: `Failed parsing sealed object JSON`).

## 11. Security Considerations

1. **Confidentiality and integrity:** Without the secret key, tickets reveal neither plaintext nor allow forgery or modification. Metadata in the header (`<key-id>`, `<alg-code>`, `<expiration>`, `<nonce>`) and approximate payload length (exact for AEAD/CTR, 16-byte padded for CBC) are public.
2. **Per-ticket key derivation and multi-user limits:** Every ticket derives fresh encryption/MAC keys from a 192-bit random `nonce` via salted HKDF-Extract (`salt = nonce`) and `info = SHA-256(AD)`. Across `q` tickets under one master key, nonce collision probability is bounded by `q^2 / 2^193`, eliminating per-key AEAD invocation limits (such as AES-GCM's `2^32` random-IV limit).
3. **Key and full commitment (RFC 9771 §4.3.2–4.3.3):** AES-GCM, AES-OCB, and ChaCha20-Poly1305 are not natively key-committing. Prepending the 32-byte HKDF-derived `check` value binds the body to `(MK, nonce, AD)`, while the AEAD tag binds the plaintext under `(key, iv, AD)`. Finding two distinct `(MK, AD)` pairs colliding on `check` requires ~`2^128` derivations (or ~`2^80` with `hkdf-sha1`), achieving CMT-4 commitment up to the hash/check birthday bound. Encrypt-then-MAC achieves commitment through the MAC over `(AD, C)` (with collision resistance bounded by ~`2^80` when using 160-bit `hmac-sha1` tags, or ~`2^128`+ for 256-bit or wider tags).
4. **SHA-1 deprecation:** `hkdf-sha1` caps effective key strength at 160 bits and reduces commitment birthday resistance to ~`2^80`; `hmac-sha1` likewise bounds Encrypt-then-MAC commitment collision resistance to ~`2^80` due to its 160-bit tag. `sha1` exists solely for constrained interoperability; use SHA-256 or stronger for new deployments.
5. **PBKDF2 key-equivalence caveat:** Because HMAC pads keys shorter than the hash block size with `0x00` bytes and hashes keys longer than the block size, two passphrases differing only by trailing `0x00` bytes—or a long passphrase and its digest—derive identical PBKDF2 master keys. HKDF and Argon2 do not exhibit this property.
6. **Oracle and timing resistance:** `MALFORMED` and `UNRECOGNIZED` occur before authentication and reveal only configured `<key-id>` and `<alg-code>` values. Authentication executes before expiration checking so forged tickets cannot probe server clocks. All Step 5 failures collapse into a single `INTEGRITY` error. Although a wrong `check` value short-circuits before AEAD decryption, forging a valid `check` value already requires knowing the per-ticket `OKM` (with which arbitrary tickets can be forged directly), so this timing difference discloses no secret information.
7. **Status:** `Fe26.3` has not undergone an independent third-party cryptographic audit.

## 12. Test Vectors

Byte values are lowercase hexadecimal; strings are UTF-8. Complete machine-readable test suites are located in `tests/fixtures/fe26.3.json` (30 vectors generated independently with OpenSSL) and `tests/fixtures/fe26.2.json` (15 vectors sealed by `@hapi/iron` 7.0.1 and `iron-webcrypto` 2.0.0).

### 12.1 `Fe26.3` AEAD (`aes-256-gcm`, `hkdf-sha256`, no ID, no AAD, no expiration)

```text
secret            000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
kdf               hkdf-sha256
payload           {"hello":"world"}
nonce             a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7
header            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3
AD                466532362e332a2a4132353647434d2a2a6f4b47696f36536c7071656f71617172724b32757237437873724f307462613300
info              6f2c9f0baee8c2add12ca4620436a6e95b7bb90e6c2ca5477106c7b86e9057a2
key               c4d56d1d94de83731e64d56aea65e77863239d5ce45db4dfa5622cfbe6cc0f80
iv                7574c19ef44bf7375f45fdf6
check             514c9ac5f1a0c88e70473443727c65c9311c330017d09e420873aa49edd17f37
ciphertext || tag 17c40e9c702467cdb14eeda68ed042a34a1084f384d64a532090fd6d8da0c4d07f
ticket            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*UUyaxfGgyI5wRzRDcnxlyTEcMwAX0J5CCHOqSe3RfzcXxA6ccCRnzbFO7aaO0EKjShCE84TWSlMgkP1tjaDE0H8
```

### 12.2 `Fe26.3` Encrypt-then-MAC (`aes-256-cbc+hmac-sha256`, ID `k1`, AAD `["session"]`, expiration `1767229200000`)

Uses the same `secret`, `kdf`, `payload`, and `nonce` as Vector 12.1.

```text
header            Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3
AD                466532362e332a6b312a413235364342432e48533235362a313736373232393230303030302a6f4b47696f36536c7071656f71617172724b32757237437873724f3074626133000000000773657373696f6e
info              3296b8ee97e78baed040c59a2a50687dd141b54839bd943f0dfc4bfcdd858398
cipherKey         6776096fa028810c9ab46a5161cf0d3d1eb3cbf810ab6d10581a52b8fa77ebf4
macKey            488cac9936da01dc4af922282b349ba78dc001886561d4a2a0d3fa0e0438d532
iv                26434046f9824554126a72723da1a252
ciphertext        db23bab708944ae004a5499d0cce5d6e86f80b2cf1936e11c13bb73cb1e0aa4b
BE64(8 * len(AD)) 0000000000000290
tag               c58054c9de5f20915143d2e1e68c5005411b490e1bac2af20131fde923d9d046
ticket            Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*2yO6twiUSuAEpUmdDM5dbob4Cyzxk24RwTu3PLHgqkvFgFTJ3l8gkVFD0uHmjFAFQRtJDhusKvIBMf3pI9nQRg
```

### 12.3 `Fe26.3` Passphrase (`pbkdf2-sha256`, 1,000 iterations, `ticketKdf = hkdf-sha256`, `aes-256-gcm`)

Uses the same `payload`, `nonce`, `header`, `AD`, and `info` as Vector 12.1.

```text
secret            purple monkey dishwasher on a unicycle
salt              f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
masterKey         02cb3a22f7bd15a762238463872ec89c52c50d3ee717618269fc0fc286010ebf
key               66de4958baf150c48a70c53cf29b104dde5b33d209155b8b8fb5320b954dc287
iv                e439a6de5057c7c6a5e0437e
check             5a8b07c38b3a74b060c754e780713666d0ee83c00ac02ce3e46af1b2d0d95d79
ciphertext || tag 00271c9a7a81ad6b87eda004f5190caeaf0eba70d9103da511781401681d8a62fd
ticket            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*WosHw4s6dLBgx1TngHE2ZtDug8AKwCzj5GrxstDZXXkAJxyaeoGta4ftoAT1GQyurw66cNkQPaUReBQBaB2KYv0
```

### 12.4 `Fe26.2` Legacy (`@hapi/iron` 7.0.1 defaults, string password)

```text
password          some_not_random_password_that_is_also_long_enough
enc-salt          2063f5ffce53fd0077b237c7faca2a3ab02f656fd95848ca22016488adbd119d
enc-key           40f670cae32c4d4670587a02a0401fd33ae221b020b87fdb5026499ca1a14bd3
iv                7c43d41c565328bc07847ac54cce6b32
ciphertext        921201b07d5970b942252f1aef124fff86e0d4b5d370d96447aef8ead2f1d34cbbee2b56b4bebe38b30cdef637e12088
mac-salt          3327526e2f4fb5e33a73abb0af7fa07e54f4da3d5e7e619ade44ded17d772894
mac-key           e8404033ca38667418c09b6e324c56d4fd5db1fbec7106202bd75b3eda790ce1
hmac              446260594221ece48806884a5842f7522fc86a9064cbaf7fb5e12c816037a3ea
payload           {"a":1,"b":2,"c":[3,4,5],"d":{"e":"f"}}
ticket            Fe26.2**2063f5ffce53fd0077b237c7faca2a3ab02f656fd95848ca22016488adbd119d*fEPUHFZTKLwHhHrFTM5rMg*khIBsH1ZcLlCJS8a7xJP_4bg1LXTcNlkR6746tLx00y77itWtL6-OLMM3vY34SCI**3327526e2f4fb5e33a73abb0af7fa07e54f4da3d5e7e619ade44ded17d772894*RGJgWUIh7OSIBohKWEL3Ui_IapBky69_teEsgWA3o-o
```

### 12.5 `Fe26.2` Legacy (`@hapi/iron` 7.0.1, 32-byte raw key buffer)

```text
key-buffer        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
iv                d59522c1e857e8152c12e5a716605ea3
ciphertext        e6fcc76efae5c267ae6862ccf0ef80c806970c01cde443de4769cb71f679fa0145bfb59f6e35eb97ec6887496c67d397
hmac              2f5b3fc13bf777a90bf1c30e7765b76905897a773f701b4eff91ead71a9d34a1
payload           {"a":1,"b":2,"c":[3,4,5],"d":{"e":"f"}}
ticket            Fe26.2***1ZUiwehX6BUsEuWnFmBeow*5vzHbvrlwmeuaGLM8O-AyAaXDAHN5EPeR2nLcfZ5-gFFv7WfbjXrl-xoh0lsZ9OX***L1s_wTv3d6kL8cMOd2W3aQWJenc_cBtO_5Hq1xqdNKE
```

## 13. Normative and Informative References

- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) — The Base16, Base32, and Base64 Data Encodings (Section 5: Base64url).
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) — HMAC-based Extract-and-Expand Key Derivation Function (HKDF) (Section 3.1: Salt).
- [RFC 7253](https://www.rfc-editor.org/rfc/rfc7253) — The OCB Authenticated-Encryption Algorithm.
- [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) — JSON Web Algorithms (JWA) (Section 5.2.2.1: MAC input framing).
- [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) — PKCS #5: Password-Based Cryptography Specification Version 2.1 (Section 5.2: PBKDF2).
- [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) — The JavaScript Object Notation (JSON) Data Interchange Format.
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) — ChaCha20 and Poly1305 for IETF Protocols.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) — Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications (Sections 3.1 and 4).
- [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771) — Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms (Sections 4.3.2–4.3.3: Commitment).
- [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) — Recommendation for Block Cipher Modes of Operation (CBC, CTR).
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM).
- [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) — SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash.
- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-1, SHA-2), [FIPS 198-1](https://csrc.nist.gov/pubs/fips/198-1/final) (HMAC), and [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) (SHA-3).
