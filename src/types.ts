/** Algorithm used for encryption and decryption. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** Algorithm used for integrity verification. */
export type IntegrityAlgorithm = 'sha256'

/** @internal */
export type _Algorithm = EncryptionAlgorithm | IntegrityAlgorithm

/** Configuration of each supported algorithm. */
export type Algorithms = Readonly<{
  [Algorithm in EncryptionAlgorithm | IntegrityAlgorithm]: Algorithm extends EncryptionAlgorithm
    ? Readonly<{ keyBits: number; ivBits: number; name: string }>
    : Readonly<{ keyBits: number; ivBits: undefined; name: string }>
}>

/** Per-step options for encryption or integrity in {@link SealOptions}. */
export type SealOptionsSub<Algorithm extends _Algorithm = _Algorithm> = Readonly<{
  /** Random PBKDF2 salt length in bits for string passwords (`256` in {@link defaults}). */
  saltBits: number

  /** Cipher or MAC algorithm (`'aes-256-cbc'` for encryption and `'sha256'` for integrity in {@link defaults}). */
  algorithm: Algorithm

  /** Number of PBKDF2 iterations for string passwords (`1` in {@link defaults}). */
  iterations: number

  /** Minimum length (in UTF-16 code units) for string passwords (`32` in {@link defaults}; `0` if omitted). */
  minPasswordlength: number
}>

/** Options for {@link seal} and {@link unseal}. */
export type SealOptions = Readonly<{
  /** Encryption step options. */
  encryption: SealOptionsSub<EncryptionAlgorithm>

  /** Integrity step options. */
  integrity: SealOptionsSub<IntegrityAlgorithm>

  /** Sealed ticket lifetime in milliseconds where `0` disables expiration (`0` in {@link defaults}). */
  ttl: number

  /** Permitted clock skew in seconds when checking expirations (`60` in {@link defaults}). */
  timestampSkewSec: number

  /** Local clock offset in milliseconds (`0` in {@link defaults}). */
  localtimeOffsetMsec: number

  /**
   * Custom encoder for serializing data to a UTF-8 string before encryption. Defaults to recursive lossless JSON
   * stringify (payloads nested thousands of levels deep can hit the runtime call-stack limit). For permissive
   * serialization, pass `JSON.stringify`. For binary formats such as CBOR or MessagePack, wrap the output in a
   * reversible text encoding such as base64url.
   */
  encode?: (data: unknown) => string

  /**
   * Custom decoder for deserializing the decrypted UTF-8 string. Defaults to `JSON.parse`.
   * To reject `__proto__` keys like `@hapi/iron`, pass `@hapi/bourne`'s `parse`.
   */
  decode?: (data: string) => unknown
}>

/** Options for {@link generateKey}, {@link encrypt}, {@link decrypt}, and {@link hmacWithPassword}. */
export type GenerateKeyOptions<Algorithm extends _Algorithm = _Algorithm> = Pick<
  SealOptionsSub<Algorithm>,
  'algorithm' | 'iterations' | 'minPasswordlength'
> & { saltBits?: number | undefined; salt?: string | undefined; iv?: Uint8Array<ArrayBuffer> | undefined }

/** Derived or imported key and associated parameters. */
export type Key<Algorithm extends _Algorithm = _Algorithm> = Readonly<{
  key: CryptoKey
  salt: string
  iv: Algorithm extends EncryptionAlgorithm ? Uint8Array<ArrayBuffer> : undefined
}>

/** Base64url HMAC digest and salt returned by {@link hmacWithPassword}. */
export type HmacResult = Readonly<{ digest: string; salt: string }>

/** @deprecated Use {@link HmacResult} instead. */
export type HMacResult = HmacResult

/** Password string or raw key `Uint8Array`. */
export type Password = Uint8Array | string

/** Structured password shapes for rotation and separate encryption/integrity keys. */
export declare namespace password {
  /** Single password with an optional key ID for {@link seal}. */
  type Secret = Readonly<{ id?: string | undefined; secret: Password }>

  /** Separate encryption and integrity passwords with an optional key ID for {@link seal}. */
  type Specific = Readonly<{ id?: string | undefined; encryption: Password; integrity: Password }>

  /**
   * Map of key IDs to passwords for {@link unseal} (`default` handles tickets without an ID).
   *
   * Warning: `unseal()` treats any plain object as a `{ [id]: password }` map. Never pass a
   * `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()`.
   */
  type Hash = Readonly<{ [id: string]: Password | Secret | Specific }>
}
