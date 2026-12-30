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
/** Encryption ciphers supported by `Fe26.2`. */
type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc';
/** Integrity HMAC hash supported by `Fe26.2`. */
type IntegrityAlgorithm = 'sha256';
/** @internal */
type _Algorithm = EncryptionAlgorithm | IntegrityAlgorithm;
/** Configuration for either the encryption or integrity step in {@link SealOptions}. */
interface SealOptionsSub<Algorithm extends _Algorithm = _Algorithm> {
  /** Random PBKDF2 salt length in bits for string passwords (`256` in {@link defaults}). */
  saltBits: number;
  /** Cipher (`'aes-256-cbc'` or `'aes-128-ctr'`) or integrity hash (`'sha256'`). */
  algorithm: Algorithm;
  /** PBKDF2-HMAC-SHA1 iteration count for string passwords (`1` in {@link defaults}). */
  iterations: number;
  /** Minimum length (in UTF-16 code units) for string passwords (`32` in {@link defaults}; `0` if omitted). */
  minPasswordlength: number;
}
/** Options for {@link seal} and {@link unseal}. Clone {@link defaults} to override individual fields. */
interface SealOptions {
  /** Encryption step options. */
  encryption: SealOptionsSub<EncryptionAlgorithm>;
  /** Integrity step options. */
  integrity: SealOptionsSub<IntegrityAlgorithm>;
  /** Ticket lifetime in milliseconds where `0` disables expiration (`0` in {@link defaults}). Used by `seal` only. */
  ttl: number;
  /** Clock skew tolerance in seconds when validating expirations (`60` in {@link defaults}). Used by `unseal` only. */
  timestampSkewSec: number;
  /** Local clock offset in milliseconds added to `Date.now()` before flooring (`0` in {@link defaults}). */
  localtimeOffsetMsec: number;
}
/** String password (stretched with PBKDF2-HMAC-SHA1) or raw key buffer (`Uint8Array`). */
type Password = Uint8Array | string;
/** Options for {@link generateKey}, {@link encrypt}, {@link decrypt}, and {@link hmacWithPassword}. */
type GenerateKeyOptions<Algorithm extends _Algorithm = _Algorithm> = Pick<SealOptionsSub<Algorithm>, 'algorithm' | 'iterations' | 'minPasswordlength'> & {
  /** Random salt size in bits when `salt` is omitted. */
  saltBits?: number | undefined;
  /** Explicit hex salt string for PBKDF2 (required by {@link decrypt} for string passwords). */
  salt?: string | undefined;
  /** Explicit initialization vector bytes (required by {@link decrypt}). */
  iv?: Uint8Array | undefined;
  /** @deprecated Ignored at runtime; HMAC mode is inferred from `algorithm`. */
  hmac?: boolean | undefined;
};
/** Derived or imported `CryptoKey` and its associated parameters. */
interface Key {
  /** Non-extractable WebCrypto key. */
  key: CryptoKey;
  /** Hex salt used for PBKDF2, or `''` for raw key buffers. */
  salt: string;
  /** Initialization vector bytes; `undefined` at runtime for `'sha256'` unless explicitly provided in `options`. */
  iv: Uint8Array;
}
/** Unpadded base64url HMAC digest and salt returned by {@link hmacWithPassword}. */
interface HMacResult {
  /** Unpadded base64url HMAC-SHA256 digest. */
  digest: string;
  /** Hex salt used for PBKDF2, or `''` for raw key buffers. */
  salt: string;
}
/** Structured password shapes for key rotation and separate encryption/integrity keys. */
declare namespace password {
  /** Single password for both steps, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  interface Secret {
    id?: string | undefined;
    secret: Password;
  }
  /** Separate encryption and integrity passwords, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  interface Specific {
    id?: string | undefined;
    encryption: Password;
    integrity: Password;
  }
  /**
   * Map of key IDs to passwords for {@link unseal} (`default` handles tickets without an ID).
   * Only own properties are consulted; empty-string or `undefined` entries count as missing at runtime. Never pass a
   * `seal` password object (`{ id, secret }` or `{ encryption, integrity }`) directly to `unseal`.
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
 * Decodes an unpadded (or validly `=`-padded) base64url string into bytes (RFC 4648 §5).
 * Ignores unused trailing bits, so multiple encoded strings can decode to the same bytes.
 */
export declare function base64urlDecode(input: string): Uint8Array;
/** Encodes a `Uint8Array` or UTF-8 string into an unpadded base64url string (RFC 4648 §5). */
export declare function base64urlEncode(input: Uint8Array | string): string;
/** Default `@hapi/iron`-compatible options (`aes-256-cbc`, `sha256`, 1 PBKDF2 iteration, no TTL, 60s skew). */
export declare const defaults: SealOptions;
/** MAC normalization format version (`'2'`). */
export declare const macFormatVersion = "2";
/** Ticket and MAC normalization prefix (`'Fe26.2'`). */
export declare const macPrefix = "Fe26.2";
/** Shallowly clones `options` and its `encryption`/`integrity` steps. */
export declare function clone(options: SealOptions): SealOptions;
/** Generates cryptographically strong random bytes for a finite bit count `>= 1` (rounded up to whole bytes). */
export declare function randomBits(_crypto: _Crypto, bits: number): Uint8Array;
/** Derives (for string passwords) or imports (for raw `Uint8Array` keys) a `CryptoKey` and associated parameters. */
export declare function generateKey(_crypto: _Crypto, password: Password, options: GenerateKeyOptions): Promise<Key>;
/**
 * Low-level unauthenticated encryption of a well-formed UTF-16 string.
 *
 * Warning: provides no integrity protection. Pair with an HMAC over IV and ciphertext (verify before decrypting), or
 * use {@link seal} / {@link unseal}.
 */
export declare function encrypt(_crypto: _Crypto, password: Password, options: GenerateKeyOptions<EncryptionAlgorithm>, data: string): Promise<{
  encrypted: Uint8Array;
  key: Key;
}>;
/**
 * Low-level unauthenticated decryption of ciphertext bytes (`options.iv` and, for string passwords, `options.salt` are
 * required). Plaintext is decoded as UTF-8 (replacing invalid sequences with U+FFFD).
 *
 * Warning: unauthenticated AES-CBC/CTR is malleable and vulnerable to padding-oracle attacks on untrusted ciphertext.
 * Always verify an HMAC over IV and ciphertext before calling `decrypt`, or use {@link seal} / {@link unseal}.
 */
export declare function decrypt(_crypto: _Crypto, password: Password, options: GenerateKeyOptions<EncryptionAlgorithm>, data: Uint8Array | string): Promise<string>;
/** Calculates an unpadded base64url HMAC-SHA256 digest and salt over a well-formed UTF-16 string. */
export declare function hmacWithPassword(_crypto: _Crypto, password: Password, options: GenerateKeyOptions<IntegrityAlgorithm>, data: string): Promise<HMacResult>;
/** Serializes (`JSON.stringify`), encrypts, and signs a value into an `Fe26.2` ticket string. */
export declare function seal(_crypto: _Crypto, object: unknown, password: RawPassword, options: SealOptions): Promise<string>;
/** Verifies, decrypts, and decodes an `Fe26.2` ticket string into its original value (or `null` for empty plaintext). */
export declare function unseal(_crypto: _Crypto, sealed: string, password: Password | password.Hash, options: SealOptions): Promise<unknown>;
export type { EncryptionAlgorithm, GenerateKeyOptions, HMacResult, IntegrityAlgorithm, Key, Password, RawPassword, SealOptions, SealOptionsSub, _Algorithm, password };