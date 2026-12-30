/** Encryption ciphers supported by `Fe26.2`. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** Integrity HMAC hash supported by `Fe26.2`. */
export type IntegrityAlgorithm = 'sha256'

/** @internal */
export type _Algorithm = EncryptionAlgorithm | IntegrityAlgorithm

/** Configuration of each supported algorithm. */
export type Algorithms = Readonly<{
  [Algorithm in EncryptionAlgorithm | IntegrityAlgorithm]: Algorithm extends EncryptionAlgorithm
    ? Readonly<{ keyBits: number; ivBits: number; name: string }>
    : Readonly<{ keyBits: number; ivBits: undefined; name: string }>
}>

/** Configuration for either the encryption or integrity step in {@link SealOptions}. */
export type SealOptionsSub<Algorithm extends _Algorithm = _Algorithm> = Readonly<{
  /** Random PBKDF2 salt length in bits for string passwords (`256` in {@link defaults}). */
  saltBits: number

  /** Cipher (`'aes-256-cbc'` or `'aes-128-ctr'`) or integrity hash (`'sha256'`). */
  algorithm: Algorithm

  /** PBKDF2-HMAC-SHA1 iteration count for string passwords (`1` in {@link defaults}). */
  iterations: number

  /** Minimum length (in UTF-16 code units) for string passwords (`32` in {@link defaults}; `0` if omitted). */
  minPasswordlength: number
}>

/** Options for {@link seal} and {@link unseal}. Spread {@link defaults} to override individual fields. */
export type SealOptions = Readonly<{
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

  /**
   * Synchronous serializer replacing the default recursive lossless JSON encoder (payloads nested thousands of levels
   * deep can hit the runtime call-stack limit). Must return a well-formed UTF-16 string; pass `JSON.stringify` for
   * permissive serialization, or wrap binary formats such as CBOR or MessagePack in base64url.
   */
  encode?: (data: unknown) => string

  /**
   * Deserializer replacing the default `JSON.parse` parser. Runs only after authentication and TTL checks.
   * Pass `@hapi/bourne`'s `parse` to reject `__proto__` keys like `@hapi/iron`.
   */
  decode?: (data: string) => unknown
}>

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
  iv?: Uint8Array<ArrayBuffer> | undefined
}

/** Derived or imported `CryptoKey` and its associated parameters. */
export type Key<Algorithm extends _Algorithm = _Algorithm> = Readonly<{
  /** Non-extractable WebCrypto key. */
  key: CryptoKey
  /** Hex salt used for PBKDF2, or `''` for raw key buffers. */
  salt: string
  /** Initialization vector bytes for encryption algorithms, or `undefined` for `'sha256'`. */
  iv: Algorithm extends EncryptionAlgorithm ? Uint8Array<ArrayBuffer> : undefined
}>

/** Unpadded base64url HMAC digest and salt returned by {@link hmacWithPassword}. */
export type HmacResult = Readonly<{
  /** Unpadded base64url HMAC-SHA256 digest. */
  digest: string
  /** Hex salt used for PBKDF2, or `''` for raw key buffers. */
  salt: string
}>

/** @deprecated Use {@link HmacResult} instead. */
export type HMacResult = HmacResult

/** String password (stretched with PBKDF2-HMAC-SHA1) or raw key buffer (`Uint8Array`). */
export type Password = Uint8Array | string

/** Structured password shapes for key rotation and separate encryption/integrity keys. */
export declare namespace password {
  /** Single password for both steps, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  type Secret = Readonly<{ id?: string | undefined; secret: Password }>

  /** Separate encryption and integrity passwords, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  type Specific = Readonly<{ id?: string | undefined; encryption: Password; integrity: Password }>

  /**
   * Map of key IDs to passwords for {@link unseal} (`default` handles tickets without an ID).
   * Only own properties are consulted; empty-string or `undefined` entries count as missing at runtime. Never pass a
   * `seal` password object (`{ id, secret }` or `{ encryption, integrity }`) directly to `unseal`.
   */
  type Hash = Readonly<{ [id: string]: Password | Secret | Specific }>
}
