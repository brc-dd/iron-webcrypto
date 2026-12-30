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

import type { _Crypto, Usage } from './_crypto.ts'
import {
  type Bytes,
  decodeCanonicalBase64url,
  decodeUtf8,
  decodeUtf8Lossy,
  encodeUtf8,
  isWellFormedString,
  timingSafeEqual,
} from './encoding.ts'
import {
  cipherParams,
  deriveOrImportKey,
  HMAC_BYTES,
  lookupPassword,
  normalizePassword,
  PASSWORD_ID_RE,
  pickStepOptions,
  randomBytes,
  resolveAlgorithm,
  sharedPbkdf2BaseKey,
  snapshotSecret,
  zeroSecret,
} from './keys.ts'
import type {
  EncryptionAlgorithm,
  GenerateKeyOptions,
  HMacResult,
  IntegrityAlgorithm,
  Key,
  Password,
  password,
  RawPassword,
  SealOptions,
} from './types.ts'
import { base64urlDecode, base64urlEncode } from './utils.ts'
import { isObject, readClock, toDataBytes } from './validate.ts'

export { algorithms } from './keys.ts'
export type * from './types.ts'
export * from './utils.ts'

type SealedParts = [
  prefix: string,
  passwordId: string,
  encryptionSalt: string,
  ivB64: string,
  encryptedB64: string,
  expiration: string,
  hmacSalt: string,
  hmacDigestB64: string,
]

const EXPIRATION_RE = /^\d+$/

/** The default encryption and integrity settings. */
export const defaults: SealOptions = {
  encryption: { saltBits: 256, algorithm: 'aes-256-cbc', iterations: 1, minPasswordlength: 32 },
  integrity: { saltBits: 256, algorithm: 'sha256', iterations: 1, minPasswordlength: 32 },
  ttl: 0,
  timestampSkewSec: 60,
  localtimeOffsetMsec: 0,
}

/** MAC normalization format version. */
export const macFormatVersion = '2'

/** MAC normalization prefix. */
export const macPrefix = 'Fe26.2'

/** Clones the options object. */
export function clone(options: SealOptions): SealOptions {
  return { ...options, encryption: { ...options.encryption }, integrity: { ...options.integrity } }
}

/**
 * Generates cryptographically strong pseudorandom bits.
 *
 * @param _crypto WebCrypto implementation
 * @param bits Number of bits to generate (finite number >= 1, rounded up to whole bytes)
 * @returns Random bytes as a `Uint8Array`
 */
export function randomBits(_crypto: _Crypto, bits: number): Uint8Array {
  return randomBytes(_crypto, bits)
}

/**
 * Generates a key from a password string or raw `Uint8Array`.
 *
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Algorithm and PBKDF2 key-derivation options
 * @returns Object containing `key`, `salt`, and `iv` (`iv` is `undefined` for `'sha256'` unless provided in `options`)
 */
export async function generateKey(_crypto: _Crypto, password: Password, options: GenerateKeyOptions): Promise<Key> {
  // Do not zero `secret`: the returned CryptoKey may retain a view of it on runtimes like webcrypto-core 1.7.x.
  const secret = snapshotSecret(password)
  if (!isObject(options)) throw new Error('Bad options')
  const alg = resolveAlgorithm(options.algorithm)
  const usages: Usage[] = alg.isHmac ? ['sign', 'verify'] : ['encrypt', 'decrypt']
  return deriveOrImportKey(_crypto, secret, options, alg, usages)
}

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
export async function encrypt(
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: string,
): Promise<{ encrypted: Uint8Array; key: Key }> {
  // Do not zero `secret`: the returned `key` may retain a view of it on runtimes like webcrypto-core 1.7.x.
  const secret = snapshotSecret(password)
  if (!isObject(options)) throw new Error('Bad options')
  const { algorithm } = options
  const alg = resolveAlgorithm(algorithm, 'encryption')
  const dataBytes = toDataBytes(data)
  const key = await deriveOrImportKey(_crypto, secret, options, alg, ['encrypt', 'decrypt'])
  const encrypted = await _crypto.subtle.encrypt(cipherParams(algorithm, key.iv), key.key, dataBytes)
  return { encrypted: new Uint8Array(encrypted), key }
}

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
export async function decrypt(
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<string> {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    const { algorithm } = options
    const alg = resolveAlgorithm(algorithm, 'encryption')
    const dataBytes = toDataBytes(data)
    const key = await deriveOrImportKey(_crypto, secret, options, alg, ['encrypt', 'decrypt'], undefined, true)
    const decrypted = await _crypto.subtle.decrypt(cipherParams(algorithm, key.iv), key.key, dataBytes)
    return decodeUtf8Lossy(decrypted)
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Calculates an HMAC digest.
 *
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Integrity algorithm and key-derivation options
 * @param data Well-formed UTF-16 string to calculate the HMAC over
 * @returns Object containing the base64url `digest` and `salt`
 */
export async function hmacWithPassword(
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<IntegrityAlgorithm>,
  data: string,
): Promise<HMacResult> {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    if (typeof data !== 'string' || !isWellFormedString(data)) {
      throw new TypeError('Data must be a well-formed string')
    }
    const alg = resolveAlgorithm(options.algorithm, 'integrity')
    const key = await deriveOrImportKey(_crypto, secret, options, alg, ['sign', 'verify'])
    const signed = await _crypto.subtle.sign({ name: 'HMAC' }, key.key, encodeUtf8(data))
    return { digest: base64urlEncode(new Uint8Array(signed)), salt: key.salt }
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Serializes, encrypts, and signs a value into an `Fe26.2` ticket string.
 *
 * @param _crypto WebCrypto implementation
 * @param object Value to seal
 * @param password Password string, raw `Uint8Array`, or `{ id?, secret }` / `{ id?, encryption, integrity }` object
 * @param options Sealing options (algorithms, PBKDF2 settings, `ttl`, and clock offset)
 * @returns Sealed `Fe26.2` ticket string
 */
export async function seal(
  _crypto: _Crypto,
  object: unknown,
  password: RawPassword,
  options: SealOptions,
): Promise<string> {
  if (!password) throw new Error('Empty password')
  if (!isObject(options)) throw new Error('Bad options')

  const now = readClock(options.localtimeOffsetMsec)
  const ttl = options.ttl ?? 0
  if (!Number.isFinite(ttl) || Math.abs(ttl) >= 1e21) throw new Error('Bad options: ttl')

  // Serialize before key validation so cyclic or ill-formed objects fail fast, while deferring `undefined`
  // stringification errors until after password/option validation for v1 compatibility.
  const objectString = JSON.stringify(object)
  const plaintext = typeof objectString === 'string' ? toDataBytes(objectString) : undefined

  const { id, encryption, integrity } = normalizePassword(password, true)
  try {
    if (id && !PASSWORD_ID_RE.test(id)) throw new Error('Invalid password id')
    const { encryption: encStep, integrity: intStep } = options
    if (!isObject(encStep) || !isObject(intStep)) throw new Error('Bad options')
    const encOpts = pickStepOptions(encStep)
    const intOpts = pickStepOptions(intStep)

    const encAlg = resolveAlgorithm(encOpts.algorithm, 'encryption')
    const intAlg = resolveAlgorithm(intOpts.algorithm, 'integrity')
    const getBaseKey = sharedPbkdf2BaseKey(_crypto, encryption, integrity)

    const [encKey, intKey] = await Promise.all([
      deriveOrImportKey(_crypto, encryption, encOpts, encAlg, ['encrypt'], getBaseKey),
      deriveOrImportKey(_crypto, integrity, intOpts, intAlg, ['sign'], getBaseKey),
    ])

    const encrypted = new Uint8Array(
      await _crypto.subtle.encrypt(
        cipherParams(encOpts.algorithm, encKey.iv),
        encKey.key,
        plaintext ?? toDataBytes(objectString),
      ),
    )

    const expiration = ttl ? Math.floor(now + ttl) : ''
    const macBaseString = `${macPrefix}*${id}*${encKey.salt}*${base64urlEncode(encKey.iv)}*${base64urlEncode(encrypted)}*${expiration}`
    const signed = await _crypto.subtle.sign({ name: 'HMAC' }, intKey.key, encodeUtf8(macBaseString))
    return `${macBaseString}*${intKey.salt}*${base64urlEncode(new Uint8Array(signed))}`
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

/**
 * Verifies, decrypts, and reconstructs an `Fe26.2` ticket string into its original value.
 *
 * @param _crypto WebCrypto implementation
 * @param sealed Sealed ticket string generated by {@link seal}
 * @param password Password string, raw `Uint8Array`, or `{ [id]: password }` map (`default` handles tickets without an ID)
 * @param options Unsealing options (algorithms, PBKDF2 settings, `timestampSkewSec`, and clock offset)
 * @returns Verified decrypted value (or `null` for an empty plaintext)
 */
export async function unseal(
  _crypto: _Crypto,
  sealed: string,
  password: Password | password.Hash,
  options: SealOptions,
): Promise<unknown> {
  if (!password) throw new Error('Empty password')
  if (!isObject(options)) throw new Error('Bad options')

  const now = readClock(options.localtimeOffsetMsec)
  const timestampSkewSec = options.timestampSkewSec ?? 60
  if (!Number.isFinite(timestampSkewSec)) throw new Error('Bad options: timestampSkewSec')

  const parts = typeof sealed === 'string' ? sealed.split('*', 9) : []
  if (parts.length !== 8) throw new Error('Incorrect number of sealed components')

  const [prefix, passwordId, encryptionSalt, ivB64, encryptedB64, expiration, hmacSalt, hmacDigestB64] =
    parts as SealedParts

  if (prefix !== macPrefix) throw new Error('Wrong mac prefix')

  if (expiration) {
    if (!EXPIRATION_RE.test(expiration)) throw new Error('Invalid expiration')
    const exp = Number.parseInt(expiration, 10)
    if (exp <= now - timestampSkewSec * 1000) throw new Error('Expired seal')
  }

  const { encryption, integrity } = normalizePassword(lookupPassword(password, passwordId), false)
  try {
    const { encryption: encStep, integrity: intStep } = options
    if (!isObject(encStep) || !isObject(intStep)) throw new Error('Bad options')
    const encOpts = pickStepOptions(encStep)
    const intOpts = pickStepOptions(intStep)
    const intAlg = resolveAlgorithm(intOpts.algorithm, 'integrity')
    const encAlg = resolveAlgorithm(encOpts.algorithm, 'encryption')

    // Raw integrity keys bypass PBKDF2 and ignore hmacSalt (which is outside the HMAC); require it to be empty.
    if (typeof integrity !== 'string' && hmacSalt !== '') throw new Error('Bad hmac value')

    const tag = decodeCanonicalBase64url(hmacDigestB64)
    if (!tag || tag.length !== HMAC_BYTES) throw new Error('Bad hmac value')

    const getBaseKey = sharedPbkdf2BaseKey(_crypto, integrity, encryption)

    // Compute with subtle.sign and compare locally in constant time so timing safety does not depend on the provider's
    // subtle.verify (e.g. @peculiar/webcrypto 1.x uses early-exit Buffer.compare).
    const macKey = await deriveOrImportKey(
      _crypto,
      integrity,
      { ...intOpts, salt: hmacSalt },
      intAlg,
      ['sign'],
      getBaseKey,
    )

    // Slice everything before `*<hmacSalt>*<hmacDigestB64>` (2 = the two `*` delimiters).
    const macBaseString = sealed.slice(0, sealed.length - hmacSalt.length - hmacDigestB64.length - 2)
    const expected = new Uint8Array(await _crypto.subtle.sign({ name: 'HMAC' }, macKey.key, encodeUtf8(macBaseString)))
    if (!timingSafeEqual(expected, tag)) throw new Error('Bad hmac value')

    const encrypted = base64urlDecode(encryptedB64) as Bytes
    const iv = base64urlDecode(ivB64)
    const encKey = await deriveOrImportKey(
      _crypto,
      encryption,
      { ...encOpts, salt: encryptionSalt, iv },
      encAlg,
      ['decrypt'],
      getBaseKey,
    )

    const decryptedBuf = await _crypto.subtle.decrypt(cipherParams(encOpts.algorithm, encKey.iv), encKey.key, encrypted)
    const decrypted = decodeUtf8(decryptedBuf)
    if (decrypted) return JSON.parse(decrypted) as unknown
    return null
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}
