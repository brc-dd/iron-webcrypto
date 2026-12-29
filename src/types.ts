/** Algorithm used for encryption and decryption. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** Algorithm used for integrity verification. */
export type IntegrityAlgorithm = 'sha256'

/** @internal */
export type _Algorithm = EncryptionAlgorithm | IntegrityAlgorithm

/** Per-step options for encryption or integrity in `SealOptions`. */
export interface SealOptionsSub<Algorithm extends _Algorithm = _Algorithm> {
  /** Random PBKDF2 salt length in bits for string passwords (`256` in `defaults`). */
  saltBits: number

  /** Cipher or MAC algorithm (`'aes-256-cbc'` for encryption and `'sha256'` for integrity in `defaults`). */
  algorithm: Algorithm

  /** Number of PBKDF2 iterations for string passwords (`1` in `defaults`). */
  iterations: number

  /** Minimum length (in UTF-16 code units) for string passwords (`32` in `defaults`; `0` if omitted). */
  minPasswordlength: number
}

/** Options for `seal()` and `unseal()`. */
export interface SealOptions {
  /** Encryption step options. */
  encryption: SealOptionsSub<EncryptionAlgorithm>

  /** Integrity step options. */
  integrity: SealOptionsSub<IntegrityAlgorithm>

  /** Sealed ticket lifetime in milliseconds where `0` means no expiration (`0` in `defaults`). */
  ttl: number

  /** Permitted clock skew in seconds when checking expirations (`60` in `defaults`). */
  timestampSkewSec: number

  /** Local clock offset in milliseconds (`0` in `defaults`). */
  localtimeOffsetMsec: number
}

/** Password string or raw key `Uint8Array`. */
export type Password = Uint8Array | string

/** Options for `generateKey()`, `encrypt()`, `decrypt()`, and `hmacWithPassword()`. */
export type GenerateKeyOptions<Algorithm extends _Algorithm = _Algorithm> = Pick<
  SealOptionsSub<Algorithm>,
  'algorithm' | 'iterations' | 'minPasswordlength'
> & {
  saltBits?: number | undefined
  salt?: string | undefined
  iv?: Uint8Array | undefined
  /** @deprecated Ignored at runtime; HMAC mode is inferred from `algorithm`. */
  hmac?: boolean | undefined
}

/** Derived or imported key and associated parameters. */
export interface Key {
  key: CryptoKey
  salt: string
  /** Initialization vector; `undefined` at runtime for `'sha256'` unless explicitly provided in `options`. */
  iv: Uint8Array
}

/** Base64url HMAC digest and salt returned by `hmacWithPassword()`. */
export interface HMacResult {
  digest: string
  salt: string
}

export declare namespace password {
  /** Single password with an optional key ID for `seal()`. */
  interface Secret {
    id?: string | undefined
    secret: Password
  }

  /** Separate encryption and integrity passwords with an optional key ID for `seal()`. */
  interface Specific {
    id?: string | undefined
    encryption: Password
    integrity: Password
  }

  /**
   * Map of key IDs to passwords for `unseal()` (`default` handles tickets without an ID).
   *
   * Warning: `unseal()` treats any plain object as a `{ [id]: password }` map. Never pass a
   * `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()`.
   */
  type Hash = Record<string, Password | Secret | Specific>
}

/** @internal */
export type RawPassword = Password | password.Secret | password.Specific
