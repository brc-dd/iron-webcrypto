# Security Policy

This document defines the vulnerability disclosure process, supported versions, threat model, and security properties of `iron-webcrypto`. For the formal cryptographic design and rationale of `Fe26.3` and `Fe26.2`, see [SPEC.md](SPEC.md).

## Reporting a Vulnerability

Do **not** report security vulnerabilities through public GitHub issues or pull requests.

Report vulnerabilities privately through GitHub Security Advisories:

- <https://github.com/brc-dd/iron-webcrypto/security/advisories/new>

Include the package version, JavaScript runtime and version, a minimal reproduction or sample ticket (with real secrets removed), and the observed versus expected behavior.

## Supported Versions

Security fixes are backported to the latest release of each supported major line:

| Version | Status      |
| ------- | ----------- |
| 3.x     | Supported   |
| 2.x     | Supported   |
| 1.x     | Supported   |
| < 1.0   | Unsupported |

**Audit status:** The `Fe26.3` format and version 3 implementation have not undergone an independent third-party security audit.

## Security Guarantees

Under the assumptions below, an `Fe26.3` ticket provides:

1. **Confidentiality:** An adversary without the secret key cannot recover the plaintext payload.
2. **Integrity and authenticity:** An adversary without the secret key cannot forge a valid ticket or modify any header field, associated data, or body bytes of an existing ticket.
3. **Context binding:** A ticket sealed with one ordered list of `aad` parts will not unseal under any different list of `aad` parts.
4. **Key and full commitment:** A ticket body commits to its key, nonce, associated data, and plaintext (via a 256-bit HKDF check value for AEAD suites and via the MAC for Encrypt-then-MAC suites; see [SPEC.md §11](SPEC.md#11-security-considerations)).
5. **Canonical uniqueness:** Each authentic ticket has exactly one valid textual encoding; non-canonical base64url variants are rejected before authentication, preventing revocation-list bypass via re-encoding.
6. **Expiration enforcement:** Authentic tickets with an expiration are rejected once `now - clockTolerance >= expiration`.

## Threat Model and Trust Boundaries

### Untrusted Input

Only the **ticket string** passed to `unseal` is treated as hostile.

- Input length is checked against `maxLength` before regular-expression matching or decoding.
- Only `<alg-code>` and `<key-id>` are inspected prior to cryptographic authentication.
- Expiration and payload decoding execute strictly after authentication succeeds.

### Trusted Components

The host process, caller configuration, and WebCrypto runtime are trusted:

- **Caller configuration:** Keys, options, codecs, and clocks are assumed to originate from trusted application code. Arguments are read and validated once before the first `await`, and standard property access is used (a compromised/polluted `Object.prototype` is out of scope, except for `iron-webcrypto/legacy` password maps which inspect own properties only).
- **Custom hooks:** Return values from `codec.decode` are returned to the caller as-is; callers are responsible for validating decoded schemas and handling `__proto__` properties before deep-merging.
- **Realm assumption:** Binary inputs must be `Uint8Array` instances from the current JavaScript realm (cross-realm typed arrays, e.g. from `node:vm`, are rejected).
- **WebCrypto:** The runtime's `crypto.subtle` and `crypto.getRandomValues` implementations are trusted for cryptographic correctness, constant-time MAC/AEAD verification, CSPRNG quality, and copying imported key bytes.

## Non-Goals and Limitations

- **Bearer token replay:** Tickets are stateless bearer credentials. Any party possessing a valid ticket can replay it until expiration. Applications requiring revocation or one-time use must track ticket hashes or unique token IDs server-side.
- **Public metadata and length leakage:** `<key-id>`, `<alg-code>`, `<expiration>`, `<nonce>`, and payload length (exact for AEAD/CTR, 16-byte block-padded for CBC) are visible in plaintext.
- **Secret compromise:** Possession of a key's secret permits arbitrary unsealing and forging (with arbitrary expirations) for as long as that key remains configured. Compromised keys must be removed immediately without re-sealing their tickets.
- **Weak secrets with HKDF:** `hkdf-*` does not strengthen low-entropy passphrases. Use high-entropy random secrets (`>= 32` bytes) with HKDF, or stretch passphrases with PBKDF2 or Argon2.
- **PBKDF2 key equivalence:** Per HMAC/PBKDF2 semantics, passphrases differing only by trailing `0x00` bytes (or a passphrase exceeding the hash block length and its digest) derive identical PBKDF2 master keys.
- **SHA-1 ceiling:** Using `hkdf-sha1` bounds effective key strength to 160 bits and commitment collision resistance to ~`2^80`; using `hmac-sha1` in Encrypt-then-MAC suites likewise bounds commitment collision resistance to ~`2^80` due to its 160-bit tag.

## Error Exposure and Side Channels

- **Pre-authentication errors:** `MALFORMED` and `UNRECOGNIZED` occur before authentication and can reveal whether a `<key-id>` or `<alg-code>` is configured. Applications should return uniform responses to untrusted clients regardless of error code.
- **Authentication errors:** All authentication, check-value, MAC, padding, and WebCrypto errors during `unseal` collapse into `IronError('INTEGRITY')` with **no `cause`**.
- **Redaction:** Package-generated error messages never include secrets, passwords, salts, `aad`, payloads, or ticket bodies. Untrusted ticket identifiers echoed in `Fe26.3` `UNRECOGNIZED` messages are JSON-escaped and truncated to 40 characters. In `iron-webcrypto/legacy`, `Cannot find password: <id>` echoes the ticket's raw ID for `@hapi/iron` compatibility—escape legacy messages before logging.
- **Codec `cause`:** `ENCODE` and `DECODE` errors preserve what the codec threw as `error.cause`. Never return `cause` to clients; the built-in `json` codec throws a static `SyntaxError` without quoting payload bytes.
- **Check-value timing:** In AEAD suites, a mismatched 32-byte `check` value aborts before AEAD decryption. Because guessing `check` already requires the per-ticket HKDF output (which directly yields the AEAD key and IV), this short-circuit leaks no secret information.

## Key Material in Memory

- Byte-array secrets passed to `createSealer` (and raw key buffers passed to `iron-webcrypto/legacy`) are copied internally and zero-filled (`fill(0)`) immediately after WebCrypto key import or operation completion.
- Per-ticket HKDF output keying material is zero-filled in a `finally` block after each `seal`/`unseal`.
- All WebCrypto `CryptoKey` objects are imported as non-extractable (`extractable = false`).
- JavaScript strings are immutable and cannot be zeroized; callers requiring explicit memory clearing should pass `Uint8Array` secrets and clear their own buffers after `createSealer` resolves.

## Legacy Entry (`Fe26.2`) Caveats

`iron-webcrypto/legacy` exists strictly for interoperability and migration of existing `Fe26.2` tickets:

- `Fe26.2` lacks `aad`, key commitment, and a built-in `maxLength` check (applications must bound ticket length before calling `unseal`).
- `defaults` configures 1 PBKDF2-HMAC-SHA1 iteration per call, offering no brute-force resistance for weak passwords.
- **Critical misuse hazard:** Legacy `unseal` treats any plain object as a `{ [id]: password }` map. Never pass a `seal` object such as `{ id, secret }` or `{ encryption, integrity }` directly to `unseal`. Passing `{ id: 'long-id-...', secret }` treats `'id'` and `'secret'` as key IDs—rejecting legitimate tickets while accepting tickets forged with the literal `id` value as a password if it meets `minPasswordlength`. Passing `{ encryption, integrity }` allows a holder of either single password to forge tickets under key ID `'encryption'` or `'integrity'`. Always pass either a single password or an explicit map such as `{ k1: { encryption, integrity } }`.
