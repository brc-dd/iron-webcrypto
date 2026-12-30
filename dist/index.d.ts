/**
 * WebCrypto-based implementation of `@hapi/iron` (`Fe26.2`) accepting an explicit WebCrypto provider.
 *
 * @example
 * ```ts
 * import * as Iron from 'iron-webcrypto'
 *
 * const password = 'a-high-entropy-secret-of-at-least-32-chars'
 * const ticket = await Iron.seal(crypto, { user: 42 }, password, Iron.defaults)
 * const value = await Iron.unseal(crypto, ticket, password, Iron.defaults) // { user: 42 }
 * ```
 *
 * @module
 */
type U8 = ReturnType<Uint8Array['slice']>;
type Bytes = U8 | ArrayBuffer;
type Password$1 = {
  name: 'PBKDF2';
};
type Pbkdf2 = {
  name: 'PBKDF2';
  hash: 'SHA-1';
  salt: U8;
  iterations: number;
};
type Aes = {
  name: 'AES-CBC';
  length: 256;
} | {
  name: 'AES-CTR';
  length: 128;
};
type Hmac = {
  name: 'HMAC';
  hash: 'SHA-256';
  length?: 256;
};
type Cipher = {
  name: 'AES-CBC';
  iv: U8;
} | {
  name: 'AES-CTR';
  counter: U8;
  length: 128;
};
type Mac = {
  name: 'HMAC';
};
type Usage = 'encrypt' | 'decrypt' | 'sign' | 'verify';
/** Minimal WebCrypto surface required by `iron-webcrypto` v1. */
interface _Crypto<K = object> {
  readonly subtle: _SubtleCrypto<K>;
  getRandomValues(array: U8): unknown;
}
/** Minimal `SubtleCrypto` surface required by `iron-webcrypto` v1. */
interface _SubtleCrypto<K = object> {
  importKey(format: 'raw', data: Bytes, algorithm: Password$1 | Aes | Hmac, extractable: false, usages: (Usage | 'deriveKey')[]): Promise<K>;
  deriveKey(params: Pbkdf2, password: K, target: Aes | Hmac, extractable: false, usages: Usage[]): Promise<K>;
  encrypt(params: Cipher, key: K, data: Bytes): Promise<ArrayBuffer>;
  decrypt(params: Cipher, key: K, data: Bytes): Promise<ArrayBuffer>;
  sign(algorithm: Mac, key: K, data: Bytes): Promise<ArrayBuffer>;
}
/** Algorithm used for encryption and decryption. */
type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc';
/** Algorithm used for integrity verification. */
type IntegrityAlgorithm = 'sha256';
/** @internal */
type _Algorithm = EncryptionAlgorithm | IntegrityAlgorithm;
/** Per-step options for encryption or integrity in {@link SealOptions}. */
interface SealOptionsSub<Algorithm extends _Algorithm = _Algorithm> {
  /** Random PBKDF2 salt length in bits for string passwords (`256` in {@link defaults}). */
  saltBits: number;
  /** Cipher or MAC algorithm (`'aes-256-cbc'` for encryption and `'sha256'` for integrity in {@link defaults}). */
  algorithm: Algorithm;
  /** Number of PBKDF2 iterations for string passwords (`1` in {@link defaults}). */
  iterations: number;
  /** Minimum length (in UTF-16 code units) for string passwords (`32` in {@link defaults}; `0` if omitted). */
  minPasswordlength: number;
}
/** Options for {@link seal} and {@link unseal}. */
interface SealOptions {
  /** Encryption step options. */
  encryption: SealOptionsSub<EncryptionAlgorithm>;
  /** Integrity step options. */
  integrity: SealOptionsSub<IntegrityAlgorithm>;
  /** Sealed ticket lifetime in milliseconds where `0` disables expiration (`0` in {@link defaults}). */
  ttl: number;
  /** Permitted clock skew in seconds when checking expirations (`60` in {@link defaults}). */
  timestampSkewSec: number;
  /** Local clock offset in milliseconds (`0` in {@link defaults}). */
  localtimeOffsetMsec: number;
}
/** Password string or raw key `Uint8Array`. */
type Password = Uint8Array | string;
/** Options for {@link generateKey}, {@link encrypt}, {@link decrypt}, and {@link hmacWithPassword}. */
type GenerateKeyOptions<Algorithm extends _Algorithm = _Algorithm> = Pick<SealOptionsSub<Algorithm>, 'algorithm' | 'iterations' | 'minPasswordlength'> & {
  saltBits?: number | undefined;
  salt?: string | undefined;
  iv?: Uint8Array | undefined;
  /** @deprecated Ignored at runtime; HMAC mode is inferred from `algorithm`. */
  hmac?: boolean | undefined;
};
/** Derived or imported key and associated parameters. */
interface Key {
  key: CryptoKey;
  salt: string;
  /** Initialization vector; `undefined` at runtime for `'sha256'` unless explicitly provided in `options`. */
  iv: Uint8Array;
}
/** Base64url HMAC digest and salt returned by {@link hmacWithPassword}. */
interface HMacResult {
  digest: string;
  salt: string;
}
/** Structured password shapes for rotation and separate encryption/integrity keys. */
declare namespace password {
  /** Single password with an optional key ID for {@link seal}. */
  interface Secret {
    id?: string | undefined;
    secret: Password;
  }
  /** Separate encryption and integrity passwords with an optional key ID for {@link seal}. */
  interface Specific {
    id?: string | undefined;
    encryption: Password;
    integrity: Password;
  }
  /**
   * Map of key IDs to passwords for {@link unseal} (`default` handles tickets without an ID).
   *
   * Warning: `unseal()` treats any plain object as a `{ [id]: password }` map. Never pass a
   * `{ id, secret }` or `{ encryption, integrity }` object directly to `unseal()`.
   */
  type Hash = Record<string, Password | Secret | Specific>;
}
/** @internal */
type RawPassword = Password | password.Secret | password.Specific;
/** Configuration of each supported algorithm. */
export declare const algorithms: {
  readonly 'aes-128-ctr': {
    readonly keyBits: 128;
    readonly ivBits: 128;
    readonly name: 'AES-CTR';
  };
  readonly 'aes-256-cbc': {
    readonly keyBits: 256;
    readonly ivBits: 128;
    readonly name: 'AES-CBC';
  };
  readonly 'sha256': {
    readonly keyBits: 256;
    readonly name: 'SHA-256';
  };
};
/** Encodes a string as UTF-8 bytes. */
export declare function stringToBuffer(value: string): Uint8Array;
/** Decodes UTF-8 bytes to a string, preserving any leading BOM and replacing invalid sequences with U+FFFD. */
export declare function bufferToString(value: Uint8Array): string;
/**
 * Decodes an unpadded (or validly `=`-padded) base64url string into a `Uint8Array`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc4648#section-5
 */
export declare function base64urlDecode(input: string): Uint8Array;
/**
 * Encodes a `Uint8Array` or UTF-8 string into an unpadded base64url string.
 *
 * @see https://www.rfc-editor.org/rfc/rfc4648#section-5
 */
export declare function base64urlEncode(input: Uint8Array | string): string;
/** The default encryption and integrity settings. */
export declare const defaults: SealOptions;
/** MAC normalization format version. */
export declare const macFormatVersion = "2";
/** MAC normalization prefix. */
export declare const macPrefix = "Fe26.2";
/** Clones the options object. */
export declare function clone(options: SealOptions): SealOptions;
/**
 * Generates cryptographically strong pseudorandom bits.
 *
 * @param _crypto WebCrypto implementation
 * @param bits Number of bits to generate (finite number >= 1, rounded up to whole bytes)
 * @returns Random bytes as a `Uint8Array`
 */
export declare function randomBits(_crypto: _Crypto, bits: number): Uint8Array;
/**
 * Generates a key from a password string or raw `Uint8Array`.
 *
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Algorithm and PBKDF2 key-derivation options
 * @returns Object containing `key`, `salt`, and `iv` (`iv` is `undefined` for `'sha256'` unless provided in `options`)
 */
export declare function generateKey(_crypto: _Crypto, password: Password, options: GenerateKeyOptions): Promise<Key>;
/**
 * Low-level unauthenticated encryption of a well-formed UTF-16 string.
 *
 * Warning: provides no integrity protection. Pair with an HMAC over IV and ciphertext (verify before decrypting), or
 * use {@link seal} / {@link unseal}.
 *
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Encryption algorithm and key-derivation options
 * @param data Well-formed UTF-16 string to encrypt
 * @returns Object containing `encrypted` bytes and `key`
 */
export declare function encrypt(_crypto: _Crypto, password: Password, options: GenerateKeyOptions<EncryptionAlgorithm>, data: string): Promise<{
  encrypted: Uint8Array;
  key: Key;
}>;
/**
 * Low-level unauthenticated decryption of ciphertext bytes; decodes plaintext as UTF-8 (replacing invalid sequences
 * with U+FFFD).
 *
 * Warning: unauthenticated AES-CBC/CTR is malleable and vulnerable to padding-oracle attacks on untrusted ciphertext.
 * Always verify an HMAC over IV and ciphertext before calling `decrypt()`, or use {@link seal} / {@link unseal}.
 *
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Encryption algorithm and key-derivation options (must include `iv`, and `salt` for string passwords)
 * @param data Ciphertext `Uint8Array` (or string, UTF-8 encoded before decryption)
 * @returns Decrypted string
 */
export declare function decrypt(_crypto: _Crypto, password: Password, options: GenerateKeyOptions<EncryptionAlgorithm>, data: Uint8Array | string): Promise<string>;
/**
 * Calculates an HMAC digest.
 *
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Integrity algorithm and key-derivation options
 * @param data Well-formed UTF-16 string to calculate the HMAC over
 * @returns Object containing the base64url `digest` and `salt`
 */
export declare function hmacWithPassword(_crypto: _Crypto, password: Password, options: GenerateKeyOptions<IntegrityAlgorithm>, data: string): Promise<HMacResult>;
/**
 * Serializes, encrypts, and signs a value into an `Fe26.2` ticket string.
 *
 * @param _crypto WebCrypto implementation
 * @param object Value to seal
 * @param password Password string, raw `Uint8Array`, or `{ id?, secret }` / `{ id?, encryption, integrity }` object
 * @param options Sealing options (algorithms, PBKDF2 settings, `ttl`, and clock offset)
 * @returns Sealed `Fe26.2` ticket string
 */
export declare function seal(_crypto: _Crypto, object: unknown, password: RawPassword, options: SealOptions): Promise<string>;
/**
 * Verifies, decrypts, and reconstructs an `Fe26.2` ticket string into its original value.
 *
 * @param _crypto WebCrypto implementation
 * @param sealed Sealed ticket string generated by {@link seal}
 * @param password Password string, raw `Uint8Array`, or `{ [id]: password }` map (`default` handles tickets without an ID)
 * @param options Unsealing options (algorithms, PBKDF2 settings, `timestampSkewSec`, and clock offset)
 * @returns Verified decrypted value (or `null` for an empty plaintext)
 */
export declare function unseal(_crypto: _Crypto, sealed: string, password: Password | password.Hash, options: SealOptions): Promise<unknown>;
export type { EncryptionAlgorithm, GenerateKeyOptions, HMacResult, IntegrityAlgorithm, Key, Password, RawPassword, SealOptions, SealOptionsSub, _Algorithm, password };