# Iron Ticket Format Specification (`Fe26.3` and `Fe26.2`)

This document specifies the **Fe26.3** authenticated encryption ticket format and documents the interoperable legacy **Fe26.2** format originally defined by `@hapi/iron`.

Two conformant implementations configured with the same keys, algorithms, and associated data MUST interoperate when sealing and unsealing tickets.

## 1. Conventions and Notation

- **Byte operations:**
  - `a || b` denotes concatenation of byte string `a` followed by byte string `b`.
  - `BE32(n)` and `BE64(n)` denote the unsigned integer `n` encoded in 4 and 8 octets, respectively, in big-endian byte order.
  - `UTF8(s)` denotes the UTF-8 octet sequence of Unicode scalar string `s`.
  - `len(x)` denotes the length of byte string `x` in octets.
  - `int(s)` denotes the base-10 non-negative integer represented by ASCII digit string `s`.
  - Raw byte literals are written in lowercase hexadecimal.
- **Unicode scalar strings:** In `Fe26.3`, every text input contributing to secrets, salts, or associated data MUST consist solely of Unicode scalar values (no surrogate code points `U+D800` through `U+DFFF`).
- **Base64url:** Defined by [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5) without padding (`=`). A base64url string `s` is **canonical** if and only if decoding `s` succeeds and re-encoding the decoded octets as unpadded base64url yields `s` verbatim (all characters belong to `[A-Za-z0-9_-]`, `len(s) mod 4 != 1`, and all unused trailing bits in the final character are zero).
- **Symbolic error codes:** Normative failure conditions are named symbolically (`MALFORMED`, `UNRECOGNIZED`, `INTEGRITY`, `EXPIRED`, `DECODE`, `ENCODE`, `UNSUPPORTED`). Implementations map these to native error types.
- **Ticket length:** Length bounds are measured in characters (ASCII octets for any syntactically valid ticket).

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
| 4     | `<nonce>`      | `[A-Za-z0-9_-]{32}`                                                           | Unpadded base64url encoding of 24 random octets (192 bits; always canonical).    |
| 5     | `<body>`       | Non-empty canonical base64url (`[A-Za-z0-9_-]+`)                              | Construction-specific encrypted and authenticated body (Section 7).              |

- The **header** is the exact substring preceding the final `*` (fields 0 through 4 with their delimiters).
- Every valid `Fe26.3` ticket uses exclusively the character set `[A-Za-z0-9._*-]`.
- Implementations SHOULD enforce a configurable maximum ticket length (default: `65,536` characters) during both sealing and unsealing.
- **Canonical uniqueness:** Because the header is authenticated as exact UTF-8 octets and `<body>` MUST be canonical base64url, each sealed ticket has a unique textual representation.

## 3. Algorithms

`Fe26.3` defines 55 cipher suites: 7 AEAD algorithms and 48 Encrypt-then-MAC (EtM) combinations (6 ciphers × 8 MACs). Implementations MAY support a subset of suites and MUST reject unsupported configurations.

### 3.1 AEAD Algorithms

All AEAD suites use a 12-octet IV (nonce) and a 16-octet (128-bit) authentication tag.

| Name                | Wire Code | Primitive                     | Key Length | IV Length | Tag Length |
| ------------------- | --------- | ----------------------------- | ---------- | --------- | ---------- |
| `aes-128-gcm`       | `A128GCM` | AES-128-GCM (NIST SP 800-38D) | 16 octets  | 12 octets | 16 octets  |
| `aes-192-gcm`       | `A192GCM` | AES-192-GCM (NIST SP 800-38D) | 24 octets  | 12 octets | 16 octets  |
| `aes-256-gcm`       | `A256GCM` | AES-256-GCM (NIST SP 800-38D) | 32 octets  | 12 octets | 16 octets  |
| `aes-128-ocb`       | `A128OCB` | AES-128-OCB (RFC 7253)        | 16 octets  | 12 octets | 16 octets  |
| `aes-192-ocb`       | `A192OCB` | AES-192-OCB (RFC 7253)        | 24 octets  | 12 octets | 16 octets  |
| `aes-256-ocb`       | `A256OCB` | AES-256-OCB (RFC 7253)        | 32 octets  | 12 octets | 16 octets  |
| `chacha20-poly1305` | `C20P`    | ChaCha20-Poly1305 (RFC 8439)  | 32 octets  | 12 octets | 16 octets  |

### 3.2 Encrypt-then-MAC Ciphers and MACs

An Encrypt-then-MAC suite is named `<cipher>+<mac>` and encoded on the wire as `<cipher-code>.<mac-code>` (for example, `aes-256-cbc+hmac-sha256` maps to `A256CBC.HS256`).

| Cipher        | Wire Code | Primitive                                          | Key Length | IV Length |
| ------------- | --------- | -------------------------------------------------- | ---------- | --------- |
| `aes-128-ctr` | `A128CTR` | AES-128-CTR (NIST SP 800-38A, 128-bit counter)     | 16 octets  | 16 octets |
| `aes-192-ctr` | `A192CTR` | AES-192-CTR (NIST SP 800-38A, 128-bit counter)     | 24 octets  | 16 octets |
| `aes-256-ctr` | `A256CTR` | AES-256-CTR (NIST SP 800-38A, 128-bit counter)     | 32 octets  | 16 octets |
| `aes-128-cbc` | `A128CBC` | AES-128-CBC with PKCS #7 padding (NIST SP 800-38A) | 16 octets  | 16 octets |
| `aes-192-cbc` | `A192CBC` | AES-192-CBC with PKCS #7 padding (NIST SP 800-38A) | 24 octets  | 16 octets |
| `aes-256-cbc` | `A256CBC` | AES-256-CBC with PKCS #7 padding (NIST SP 800-38A) | 32 octets  | 16 octets |

| MAC             | Wire Code | Primitive                                                  | Key Length | Tag Length |
| --------------- | --------- | ---------------------------------------------------------- | ---------- | ---------- |
| `hmac-sha256`   | `HS256`   | HMAC-SHA-256 (FIPS 198-1, FIPS 180-4)                      | 32 octets  | 32 octets  |
| `hmac-sha384`   | `HS384`   | HMAC-SHA-384 (FIPS 198-1, FIPS 180-4)                      | 48 octets  | 48 octets  |
| `hmac-sha512`   | `HS512`   | HMAC-SHA-512 (FIPS 198-1, FIPS 180-4)                      | 64 octets  | 64 octets  |
| `hmac-sha3-256` | `HS3-256` | HMAC-SHA3-256 (FIPS 198-1, FIPS 202)                       | 32 octets  | 32 octets  |
| `hmac-sha3-384` | `HS3-384` | HMAC-SHA3-384 (FIPS 198-1, FIPS 202)                       | 48 octets  | 48 octets  |
| `hmac-sha3-512` | `HS3-512` | HMAC-SHA3-512 (FIPS 198-1, FIPS 202)                       | 64 octets  | 64 octets  |
| `kmac128`       | `K128`    | KMAC128 (NIST SP 800-185, `L = 256`, `S = UTF8("Fe26.3")`) | 32 octets  | 32 octets  |
| `kmac256`       | `K256`    | KMAC256 (NIST SP 800-185, `L = 256`, `S = UTF8("Fe26.3")`) | 32 octets  | 32 octets  |

- In AES-CTR, the 16-octet IV initializes the full 128-bit big-endian counter block, which increments modulo `2^128` per block.
- KMAC MUST use fixed-output KMAC128/KMAC256 (not KMACXOF) with 256-bit output (`L = 256`) and customization string `UTF8("Fe26.3")`.

## 4. Keys and Master Key Derivation

A key configuration comprises an optional `<key-id>`, a secret byte string `S` (`len(S) >= 32`), and a KDF specification. When a secret is provided as text, `S = UTF8(text)` verbatim, with no Unicode normalization and no hex or base64 decoding.

The KDF derives a **master key** `MK` and selects the hash `H_ticket` used for per-ticket HKDF (Section 6). Permitted hash identifiers are `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, and `sha3-512`.

| KDF Configuration                                                                                                                                                                         | Master Key `MK`                                                                                                                                | Ticket HKDF Hash |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `hkdf-<hash>`                                                                                                                                                                             | `MK = S`                                                                                                                                       | `<hash>`         |
| `pbkdf2-<hash>` with `salt` (`len >= 1`), `iterations` (`1..2^32 - 1`), ticket HKDF `hkdf-<h2>`                                                                                           | `MK = PBKDF2-HMAC-<hash>(password = S, salt, iterations, dkLen = 32)` (RFC 8018 §5.2)                                                          | `<h2>`           |
| `argon2d` / `argon2i` / `argon2id` with `salt` (`len >= 8`), `memory` (`8 * parallelism..2^32 - 1` KiB), `passes` (`1..2^32 - 1`), `parallelism` (`1..2^24 - 1`), ticket HKDF `hkdf-<h2>` | `MK = Argon2(variant, version = 0x13, P = S, S = salt, m = memory, t = passes, p = parallelism, K = empty, X = empty, T = 32)` (RFC 9106 §3.1) | `<h2>`           |

A 32-octet `MK` produced by PBKDF2 or Argon2 is cryptographically equivalent to configuring `MK` directly with `hkdf-<h2>`.

## 5. Associated Data Framing

Associated data binds the ticket header and an ordered sequence of zero or more external AAD byte strings `[P_1, P_2, ..., P_k]` (each with `len(P_i) < 2^32`):

```text
AD = UTF8(header) || 0x00 || BE32(len(P_1)) || P_1 || BE32(len(P_2)) || P_2 || ... || BE32(len(P_k)) || P_k
```

Because `header` consists exclusively of printable ASCII characters (never containing `0x00`) and each external part is length-prefixed with a 4-octet unsigned big-endian integer, the encoding is injective: no two distinct `(header, [P_1, ..., P_k])` pairs produce the same `AD`. An empty part `P_i = ""` encodes as `00000000` and is distinct from omitting the part.

## 6. Per-Ticket Key Derivation

Each ticket derives fresh keying material `OKM` via HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) using `H_ticket`, `MK` as input keying material (`IKM`), the 24-octet raw ticket `nonce` as `salt` (RFC 5869 §3.1), and the SHA-256 digest of `AD` as `info`:

```text
info = SHA-256(AD)
OKM  = HKDF(H_ticket, IKM = MK, salt = nonce, info = info, L)
```

`info` always uses `SHA-256` (32 octets) regardless of `H_ticket`, ensuring bounded `info` length across cryptographic libraries that restrict HKDF `info` size.

| Construction     | Total Length `L`                    | Key Material Partition (in byte order)                                          |
| ---------------- | ----------------------------------- | ------------------------------------------------------------------------------- |
| AEAD             | `key_len + 12 + 32`                 | `key` (`key_len`) \|\| `iv` (`12`) \|\| `check` (`32`)                          |
| Encrypt-then-MAC | `cipher_key_len + mac_key_len + 16` | `cipher_key` (`cipher_key_len`) \|\| `mac_key` (`mac_key_len`) \|\| `iv` (`16`) |

## 7. Sealing Procedure (`Fe26.3`)

Inputs: primary key `(key_id, MK, H_ticket)`, primary suite, payload byte string `M`, external AAD parts `[P_1, ..., P_k]`, lifetime `ttl >= 0`, current time `now` (Unix epoch milliseconds), and `max_length`.

1. If `ttl > 0`, compute `expires_at = now + ttl`. Reject if `expires_at >= 2^53`; otherwise set `expiration` to the base-10 ASCII representation of `expires_at`. If `ttl == 0`, set `expiration = ""`.
2. Compute the exact resulting ticket length from `header` length and construction body length. If it exceeds `max_length`, reject with `ENCODE`.
3. Sample 24 cryptographically secure random octets as `nonce` and form:
   ```text
   header = "Fe26.3*" || key_id || "*" || alg_code || "*" || expiration || "*" || base64url(nonce)
   ```
4. Construct `AD` (Section 5) and derive `OKM` (Section 6).
5. Compute `body`:
   - **AEAD:**
     ```text
     body = check || AEAD-Encrypt(key, iv, plaintext = M, aad = AD)
     ```
     where `AEAD-Encrypt` outputs `ciphertext || tag` (16-octet tag).
   - **Encrypt-then-MAC:**
     ```text
     C    = Cipher-Encrypt(cipher_key, iv, M)
     tag  = MAC(mac_key, AD || C || BE64(8 * len(AD)))
     body = C || tag
     ```
     (MAC framing follows [RFC 7518 §5.2.2.1](https://www.rfc-editor.org/rfc/rfc7518#section-5.2.2.1)).
6. Output `header || "*" || base64url(body)`.

## 8. Unsealing Procedure (`Fe26.3`)

Inputs: candidate `ticket`, configured suites, configured keys, external AAD parts `[P_1, ..., P_k]`, current time `now`, `clock_tolerance >= 0`, and `max_length`.

Verification steps MUST execute in the following strict precedence order; the first failure terminates processing:

| Step | Verification                                                                                                          | Error Code     |
| ---- | --------------------------------------------------------------------------------------------------------------------- | -------------- |
| 1    | `ticket` is a character string, `len(ticket) <= max_length`, matches Section 2 grammar, and `int(expiration) < 2^53`. | `MALFORMED`    |
| 2    | `<body>` decodes as canonical base64url.                                                                              | `MALFORMED`    |
| 3    | `<alg-code>` matches a configured suite.                                                                              | `UNRECOGNIZED` |
| 4    | `<key-id>` matches a configured key.                                                                                  | `UNRECOGNIZED` |
| 5    | Decode 24-octet `nonce`, build `AD`, derive `OKM`, authenticate and decrypt `body` (below).                           | `INTEGRITY`    |
| 6    | If `<expiration>` is non-empty, verify `int(expiration) > now - clock_tolerance`.                                     | `EXPIRED`      |
| 7    | Decode payload octets `M` according to application/codec semantics (Section 9).                                       | `DECODE`       |

Step 5 construction requirements:

- **AEAD:** Verify `len(body) >= 48` (32-octet check value + 16-octet tag) and compare `body[0..32]` to `check` in constant time. If unequal, fail with `INTEGRITY` without decrypting. Otherwise run `AEAD-Decrypt(key, iv, body[32..], AD)`.
- **Encrypt-then-MAC:** Verify `len(body) >= tag_len`, split `C = body[0..len-tag_len]` and `tag = body[len-tag_len..]`, verify `MAC(mac_key, AD || C || BE64(8 * len(AD))) == tag` in constant time, and only then run `Cipher-Decrypt(cipher_key, iv, C)`.
- Any cryptographic, length, check-value, tag, or padding error in Step 5 MUST collapse to the single error `INTEGRITY` with no diagnostic detail.

**Rotation check:** Given an authentic ticket, it was sealed with a specific `(key_id, alg_code)` pair if and only if it begins with `Fe26.3*<key_id>*<alg_code>*`.

## 9. Payload Semantics

`Fe26.3` treats the payload as an opaque octet sequence. Applications agree on payload encoding (for example, compact UTF-8 JSON per [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259), CBOR, or Protobuf). When decoding UTF-8 JSON, implementations SHOULD enforce strict UTF-8 validation without stripping a leading BOM (`0xEF 0xBB 0xBF`).

## 10. Legacy `Fe26.2` Format

`Fe26.2` is the legacy ticket format originally defined by `@hapi/iron`. A ticket consists of eight `*`-delimited fields:

```text
Fe26.2*<id>*<enc-salt>*<iv>*<ciphertext>*<expiration>*<mac-salt>*<hmac>
```

| Index | Field          | Form                                                                                      |
| ----- | -------------- | ----------------------------------------------------------------------------------------- |
| 0     | Prefix         | Literal `Fe26.2`                                                                          |
| 1     | `<id>`         | Sealed as `[A-Za-z0-9_]*`; unsealing accepts any string without `*`.                      |
| 2     | `<enc-salt>`   | Lowercase hex random octets (default 256 bits) for text passwords; empty for key buffers. |
| 3     | `<iv>`         | Unpadded base64url of 16 random octets.                                                   |
| 4     | `<ciphertext>` | Unpadded base64url of encrypted payload.                                                  |
| 5     | `<expiration>` | Empty, or `[1-9][0-9]*` (Unix epoch milliseconds).                                        |
| 6     | `<mac-salt>`   | Lowercase hex random octets (default 256 bits) for text passwords; empty for key buffers. |
| 7     | `<hmac>`       | Canonical unpadded base64url of 32-octet HMAC-SHA-256 tag.                                |

### 10.1 Cryptography (`Fe26.2`)

- **Key derivation:** Encryption and integrity steps each accept a text password or a raw key buffer:
  - Text password: `PBKDF2-HMAC-SHA1(UTF8(password), UTF8(salt), iterations, key_len)`. Text passwords MUST meet the configured minimum length (default: `32` characters); during unsealing, a too-short password is a configuration error checked after Step 4 and before HMAC verification. Unlike `Fe26.3`, `Fe26.2` does not require well-formed Unicode in passwords; ill-formed code units are replaced with `U+FFFD` (`ef bf bd`) during UTF-8 encoding for `@hapi/iron` compatibility.
  - Raw key buffer: used directly without PBKDF2. Encryption buffers MUST equal the exact cipher key length (32 octets for `aes-256-cbc`, 16 octets for `aes-128-ctr`). Integrity buffers MUST be at least 32 octets.
- **Encryption:** `aes-256-cbc` (PKCS #7 padding) or `aes-128-ctr` (128-bit counter) over `UTF8(payload_text)`.
- **Integrity:**
  ```text
  base   = "Fe26.2*" || id || "*" || enc-salt || "*" || iv || "*" || ciphertext || "*" || expiration
  hmac   = HMAC-SHA-256(integrity_key, UTF8(base))
  ticket = base || "*" || mac-salt || "*" || base64url(hmac)
  ```

### 10.2 Unsealing Order (`Fe26.2`)

1. Split on `*`; require 8 fields (`MALFORMED`: `Incorrect number of sealed components`).
2. Verify prefix is `Fe26.2` (`MALFORMED`: `Wrong mac prefix`).
3. Verify `<expiration>` is empty or matches `^[1-9][0-9]*$` (`MALFORMED`: `Invalid expiration`).
4. Resolve password for `<id>` (`UNRECOGNIZED`: `Cannot find password: <id|default>`). A verifier configured with a single password (rather than a map) applies it to every `<id>`; a verifier configured with a password map looks up `<id>` directly, or `default` when `<id>` is empty.
5. Require canonical 32-octet base64url `<hmac>`, require `<mac-salt> == ""` when the integrity password is a raw key buffer (since `<mac-salt>` is outside `base`), and verify `HMAC-SHA-256(integrity_key, UTF8(base))` in constant time (`INTEGRITY`: `Bad hmac value`).
6. If `<expiration>` is non-empty, verify `int(expiration) > now - clock_skew_sec * 1000` (`EXPIRED`: `Expired seal`).
7. Derive encryption key from `<enc-salt>`, decode `<iv>` and `<ciphertext>` (unpadded base64url), and decrypt (`INTEGRITY`: `Bad encrypted value`).
8. Decode plaintext as strict UTF-8 (preserving any leading BOM) and parse payload (`DECODE`: `Failed parsing sealed object JSON`).

`<iv>` and `<ciphertext>` are covered by the HMAC as text, so only a holder of the integrity key can alter their encoding. Characters outside the base64url alphabet (including `=` padding and whitespace) MUST fail at Step 7; non-zero trailing bits in the final base64url character MAY be accepted for compatibility with `@hapi/iron`.

Compared with `@hapi/iron` 7.0.1, this specification enforces five stricter requirements:

- Password resolution and HMAC verification execute before expiration checking (`@hapi/iron` checks expiration first).
- `<mac-salt>` MUST be empty when the integrity password is a raw key buffer.
- `<expiration>` MUST NOT contain a leading `0`.
- `<iv>` and `<ciphertext>` MUST contain only unpadded base64url characters (`[A-Za-z0-9_-]`), rejecting `=` padding and whitespace.
- Decrypted plaintext MUST be well-formed UTF-8 (`@hapi/iron` substitutes `U+FFFD`).

## 11. Security Considerations

1. **Confidentiality and integrity:** Without the secret key, tickets conceal the payload and prevent forgery or modification. Header metadata (`<key-id>`, `<alg-code>`, `<expiration>`, `<nonce>`) and payload length (exact for AEAD/CTR, 16-octet block-padded for CBC) are public.
2. **Per-ticket key derivation and invocation bounds:** Every ticket derives fresh encryption and MAC keys from a 192-bit random `nonce` via salted HKDF-Extract (`salt = nonce`) and `info = SHA-256(AD)`. Across `q` tickets under one master key, nonce collision probability is bounded by `q^2 / 2^193`, avoiding per-key AEAD invocation ceilings such as AES-GCM's `2^32` random-IV bound.
3. **Key and full commitment (RFC 9771 §4.3.2–4.3.3):** AES-GCM, AES-OCB, and ChaCha20-Poly1305 are not natively key-committing. Prepending the 32-octet HKDF-derived `check` value binds the body to `(MK, nonce, AD)`, while the AEAD tag binds the plaintext under `(key, iv, AD)`. Finding two distinct `(MK, AD)` pairs colliding on `check` requires ~`2^128` derivations, achieving CMT-4 commitment up to the 256-bit check birthday bound. Encrypt-then-MAC achieves commitment through the MAC over `(AD, C)`; every supported MAC uses a key and tag of at least 32 octets, providing ~`2^128` or greater commitment resistance.
4. **PBKDF2 key equivalence:** Because HMAC pads keys shorter than the hash block size with `0x00` octets and hashes keys longer than the block size, two passphrases differing only by trailing `0x00` octets (or a long passphrase and its digest) derive identical PBKDF2 master keys. HKDF and Argon2 do not share this property.
5. **Oracle and timing resistance:** `MALFORMED` and `UNRECOGNIZED` occur prior to authentication and reveal only configured `<key-id>` and `<alg-code>` values. Authentication executes before expiration checking so forged tickets cannot probe verifier clocks. All Step 5 failures collapse into a single `INTEGRITY` error. Although a mismatched `check` value short-circuits before AEAD decryption, computing a valid `check` value already requires the per-ticket `OKM` (with which arbitrary tickets can be forged directly), so this timing difference reveals no secret information.
6. **Audit status:** `Fe26.3` has not undergone an independent third-party cryptographic audit.

## 12. Test Vectors

Byte values are lowercase hexadecimal; strings are UTF-8. Additional machine-readable test vectors are provided in `tests/fixtures/fe26.3.json` (29 `Fe26.3` vectors) and `tests/fixtures/fe26.2.json` (15 `Fe26.2` vectors).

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
cipher_key        6776096fa028810c9ab46a5161cf0d3d1eb3cbf810ab6d10581a52b8fa77ebf4
mac_key           488cac9936da01dc4af922282b349ba78dc001886561d4a2a0d3fa0e0438d532
iv                26434046f9824554126a72723da1a252
ciphertext        db23bab708944ae004a5499d0cce5d6e86f80b2cf1936e11c13bb73cb1e0aa4b
BE64(8 * len(AD)) 0000000000000290
tag               c58054c9de5f20915143d2e1e68c5005411b490e1bac2af20131fde923d9d046
ticket            Fe26.3*k1*A256CBC.HS256*1767229200000*oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*2yO6twiUSuAEpUmdDM5dbob4Cyzxk24RwTu3PLHgqkvFgFTJ3l8gkVFD0uHmjFAFQRtJDhusKvIBMf3pI9nQRg
```

### 12.3 `Fe26.3` Passphrase (`pbkdf2-sha256`, 1,000 iterations, ticket HKDF `hkdf-sha256`, `aes-256-gcm`)

Uses the same `payload`, `nonce`, `header`, `AD`, and `info` as Vector 12.1.

```text
secret            purple monkey dishwasher on a unicycle
salt              f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
master_key        02cb3a22f7bd15a762238463872ec89c52c50d3ee717618269fc0fc286010ebf
key               66de4958baf150c48a70c53cf29b104dde5b33d209155b8b8fb5320b954dc287
iv                e439a6de5057c7c6a5e0437e
check             5a8b07c38b3a74b060c754e780713666d0ee83c00ac02ce3e46af1b2d0d95d79
ciphertext || tag 00271c9a7a81ad6b87eda004f5190caeaf0eba70d9103da511781401681d8a62fd
ticket            Fe26.3**A256GCM**oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3*WosHw4s6dLBgx1TngHE2ZtDug8AKwCzj5GrxstDZXXkAJxyaeoGta4ftoAT1GQyurw66cNkQPaUReBQBaB2KYv0
```

### 12.4 `Fe26.2` Legacy (`@hapi/iron` 7.0.1 defaults, text password)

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

### 12.5 `Fe26.2` Legacy (`@hapi/iron` 7.0.1, 32-octet raw key buffer)

```text
key-buffer        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
iv                d59522c1e857e8152c12e5a716605ea3
ciphertext        e6fcc76efae5c267ae6862ccf0ef80c806970c01cde443de4769cb71f679fa0145bfb59f6e35eb97ec6887496c67d397
hmac              2f5b3fc13bf777a90bf1c30e7765b76905897a773f701b4eff91ead71a9d34a1
payload           {"a":1,"b":2,"c":[3,4,5],"d":{"e":"f"}}
ticket            Fe26.2***1ZUiwehX6BUsEuWnFmBeow*5vzHbvrlwmeuaGLM8O-AyAaXDAHN5EPeR2nLcfZ5-gFFv7WfbjXrl-xoh0lsZ9OX***L1s_wTv3d6kL8cMOd2W3aQWJenc_cBtO_5Hq1xqdNKE
```

## 13. References

- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648): The Base16, Base32, and Base64 Data Encodings (Section 5: Base64url).
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869): HMAC-based Extract-and-Expand Key Derivation Function (HKDF) (Section 3.1: Salt).
- [RFC 7253](https://www.rfc-editor.org/rfc/rfc7253): The OCB Authenticated-Encryption Algorithm.
- [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518): JSON Web Algorithms (JWA) (Section 5.2.2.1: MAC input framing).
- [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018): PKCS #5: Password-Based Cryptography Specification Version 2.1 (Section 5.2: PBKDF2).
- [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259): The JavaScript Object Notation (JSON) Data Interchange Format.
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439): ChaCha20 and Poly1305 for IETF Protocols.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106): Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications (Sections 3.1 and 4).
- [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771): Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms (Sections 4.3.2–4.3.3: Commitment).
- [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final): Recommendation for Block Cipher Modes of Operation (CBC, CTR).
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final): Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM).
- [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final): SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash.
- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-1, SHA-2), [FIPS 198-1](https://csrc.nist.gov/pubs/fips/198-1/final) (HMAC), and [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) (SHA-3).
