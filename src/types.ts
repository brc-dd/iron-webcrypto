/** Encryption ciphers supported by `Fe26.2`. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** Integrity HMAC hash supported by `Fe26.2`. */
export type IntegrityAlgorithm = 'sha256'

/** @internal */
export type _Algorithm = EncryptionAlgorithm | IntegrityAlgorithm

/** Configuration for either the encryption or integrity step in {@link SealOptions}. */
export interface SealOptionsSub<Algorithm extends _Algorithm = _Algorithm> {
  /** Random PBKDF2 salt length in bits for string passwords (`256` in {@link defaults}). */
  saltBits: number

  /** Cipher (`'aes-256-cbc'` or `'aes-128-ctr'`) or integrity hash (`'sha256'`). */
  algorithm: Algorithm

  /** PBKDF2-HMAC-SHA1 iteration count for string passwords (`1` in {@link defaults}). */
  iterations: number

  /** Minimum length (in UTF-16 code units) for string passwords (`32` in {@link defaults}; `0` if omitted). */
  minPasswordlength: number
}

/** Options for {@link seal} and {@link unseal}. Clone {@link defaults} to override individual fields. */
export interface SealOptions {
  /** Encryption step options. */
  encryption: SealOptionsSub<EncryptionAlgorithm>

  /** Integrity step options. */
  integrity: SealOptionsSub<IntegrityAlgorithm>

  /** Ticket lifetime in milliseconds where `0` disables expiration (`0` in {@link defaults}). Used by `seal` only. */
  ttl: number

  /** Clock skew tolerance in seconds when validating expirations (`60` in {@link defaults}). Used by `unseal` only. */
  timestampSkewSec: number

  /** Local clock offset in milliseconds added to `Date.now()` before flooring (`0` in {@link defaults}). */
  localtimeOffsetMsec: number
}

/** String password (stretched with PBKDF2-HMAC-SHA1) or raw key buffer (`Uint8Array`). */
export type Password = Uint8Array | string

/** Options for {@link generateKey}, {@link encrypt}, {@link decrypt}, and {@link hmacWithPassword}. */
export type GenerateKeyOptions<Algorithm extends _Algorithm = _Algorithm> = Pick<
  SealOptionsSub<Algorithm>,
  'algorithm' | 'iterations' | 'minPasswordlength'
> & {
  /** Random salt size in bits when `salt` is omitted. */
  saltBits?: number | undefined
  /** Explicit hex salt string for PBKDF2 (required by {@link decrypt} for string passwords). */
  salt?: string | undefined
  /** Explicit initialization vector bytes (required by {@link decrypt}). */
  iv?: Uint8Array | undefined
  /** @deprecated Ignored at runtime; HMAC mode is inferred from `algorithm`. */
  hmac?: boolean | undefined
}

/** Derived or imported `CryptoKey` and its associated parameters. */
export interface Key {
  /** Non-extractable WebCrypto key. */
  key: CryptoKey
  /** Hex salt used for PBKDF2, or `''` for raw key buffers. */
  salt: string
  /** Initialization vector bytes; `undefined` at runtime for `'sha256'` unless explicitly provided in `options`. */
  iv: Uint8Array
}

/** Unpadded base64url HMAC digest and salt returned by {@link hmacWithPassword}. */
export interface HMacResult {
  /** Unpadded base64url HMAC-SHA256 digest. */
  digest: string
  /** Hex salt used for PBKDF2, or `''` for raw key buffers. */
  salt: string
}

/** Structured password shapes for key rotation and separate encryption/integrity keys. */
export declare namespace password {
  /** Single password for both steps, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  interface Secret {
    id?: string | undefined
    secret: Password
  }

  /** Separate encryption and integrity passwords, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  interface Specific {
    id?: string | undefined
    encryption: Password
    integrity: Password
  }

  /**
   * Map of key IDs to passwords for {@link unseal} (`default` handles tickets without an ID).
   * Only own properties are consulted; empty-string or `undefined` entries count as missing at runtime. Never pass a
   * `seal` password object (`{ id, secret }` or `{ encryption, integrity }`) directly to `unseal`.
   */
  type Hash = Record<string, Password | Secret | Specific>
}

/** @internal */
export type RawPassword = Password | password.Secret | password.Specific
