/**
 * WebCrypto-based implementation of `@hapi/iron` (`Fe26.2`) for sealing and unsealing JSON-like data.
 *
 * @example
 * ```ts
 * import * as Iron from 'iron-webcrypto'
 *
 * const password = 'a-high-entropy-secret-of-at-least-32-chars'
 * const ticket = await Iron.seal({ user: 42 }, password, Iron.defaults)
 * const value = await Iron.unseal(ticket, password, Iron.defaults) // { user: 42 }
 * ```
 *
 * @module
 */

import { parseJson, stringifyLossless } from './codec.ts'
import {
  decodeBase64url,
  decodeCanonicalBase64url,
  decodeUtf8,
  decodeUtf8Lossy,
  encodeBase64url,
  encodeUtf8,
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
  HmacResult,
  IntegrityAlgorithm,
  Key,
  Password,
  password,
  SealOptions,
} from './types.ts'
import { assertWebCrypto, isObject, readClock, toDataBytes } from './validate.ts'

export { algorithms } from './keys.ts'
export type * from './types.ts'

type Mutable<T> = { -readonly [K in keyof T]: T[K] }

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

const EXPIRATION_RE = /^[1-9]\d*$/

/**
 * Frozen `@hapi/iron`-compatible default options (`aes-256-cbc`, `sha256`, 1 PBKDF2 iteration, no TTL, 60s skew).
 * Copy with object spread to customize.
 */
export const defaults: SealOptions = /* @__PURE__ */ Object.freeze({
  encryption: /* @__PURE__ */ Object.freeze({
    saltBits: 256,
    algorithm: 'aes-256-cbc',
    iterations: 1,
    minPasswordlength: 32,
  }),
  integrity: /* @__PURE__ */ Object.freeze({
    saltBits: 256,
    algorithm: 'sha256',
    iterations: 1,
    minPasswordlength: 32,
  }),
  ttl: 0,
  timestampSkewSec: 60,
  localtimeOffsetMsec: 0,
})

/** MAC normalization format version (`'2'`). */
export const macFormatVersion = '2'

/** Ticket and MAC normalization prefix (`'Fe26.2'`). */
export const macPrefix = 'Fe26.2'

/**
 * Shallowly clones `options` and its `encryption`/`integrity` steps into a mutable copy.
 * @internal
 */
export function clone(
  options: SealOptions,
): Mutable<SealOptions> & {
  encryption: Mutable<SealOptions['encryption']>
  integrity: Mutable<SealOptions['integrity']>
} {
  return { ...options, encryption: { ...options.encryption }, integrity: { ...options.integrity } }
}

/**
 * Generates cryptographically strong random bytes for a finite bit count `>= 1` (rounded up to whole bytes).
 * @internal
 */
export function randomBits(bits: number): Uint8Array<ArrayBuffer> {
  assertWebCrypto()
  return randomBytes(bits)
}

/** Derives (for string passwords) or imports (for raw `Uint8Array` keys) a `CryptoKey` and associated parameters. */
export async function generateKey(
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
): Promise<Key<EncryptionAlgorithm>>
export async function generateKey(
  password: Password,
  options: GenerateKeyOptions<IntegrityAlgorithm>,
): Promise<Key<IntegrityAlgorithm>>
export async function generateKey(password: Password, options: GenerateKeyOptions): Promise<Key> {
  assertWebCrypto()
  // Do not zero `secret`: the returned CryptoKey may retain a view of it on runtimes like webcrypto-core 1.7.x.
  const secret = snapshotSecret(password)
  if (!isObject(options)) throw new Error('Bad options')
  const alg = resolveAlgorithm(options.algorithm)
  const usages: KeyUsage[] = alg.isHmac ? ['sign', 'verify'] : ['encrypt', 'decrypt']
  return deriveOrImportKey(secret, options, alg, usages)
}

/**
 * Low-level unauthenticated encryption of a well-formed UTF-16 string or `Uint8Array`.
 *
 * Warning: provides no integrity protection. Pair with an HMAC over IV and ciphertext (verify before decrypting), or
 * use {@link seal} / {@link unseal}.
 */
export async function encrypt(
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<{ encrypted: Uint8Array<ArrayBuffer>; key: Key<EncryptionAlgorithm> }> {
  assertWebCrypto()
  // Do not zero `secret`: the returned `key` may retain a view of it on runtimes like webcrypto-core 1.7.x.
  const secret = snapshotSecret(password)
  if (!isObject(options)) throw new Error('Bad options')
  const { algorithm } = options
  const alg = resolveAlgorithm(algorithm, 'encryption')
  const dataBytes = toDataBytes(data)
  const key = (await deriveOrImportKey(secret, options, alg, ['encrypt', 'decrypt'])) as Key<EncryptionAlgorithm>
  const encrypted = await crypto.subtle.encrypt(cipherParams(algorithm, key.iv), key.key, dataBytes)
  return { encrypted: new Uint8Array(encrypted), key }
}

/**
 * Low-level unauthenticated decryption of ciphertext bytes (`options.iv` and, for string passwords, `options.salt` are
 * required). Plaintext is decoded as UTF-8 (replacing invalid sequences with U+FFFD).
 *
 * Warning: unauthenticated AES-CBC/CTR is malleable and vulnerable to padding-oracle attacks on untrusted ciphertext.
 * Always verify an HMAC over IV and ciphertext before calling `decrypt`, or use {@link seal} / {@link unseal}.
 */
export async function decrypt(
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<string> {
  assertWebCrypto()
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    const { algorithm } = options
    const alg = resolveAlgorithm(algorithm, 'encryption')
    const dataBytes = toDataBytes(data)
    const key = (await deriveOrImportKey(
      secret,
      options,
      alg,
      ['encrypt', 'decrypt'],
      undefined,
      true,
    )) as Key<EncryptionAlgorithm>
    const decrypted = await crypto.subtle.decrypt(cipherParams(algorithm, key.iv), key.key, dataBytes)
    return decodeUtf8Lossy(decrypted)
  } finally {
    zeroSecret(secret)
  }
}

/** Calculates an unpadded base64url HMAC-SHA256 digest and salt over a well-formed UTF-16 string. */
export async function hmacWithPassword(
  password: Password,
  options: GenerateKeyOptions<IntegrityAlgorithm>,
  data: string,
): Promise<HmacResult> {
  assertWebCrypto()
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    if (typeof data !== 'string' || !data.isWellFormed()) throw new TypeError('Data must be a well-formed string')
    const alg = resolveAlgorithm(options.algorithm, 'integrity')
    const key = (await deriveOrImportKey(secret, options, alg, ['sign', 'verify'])) as Key<IntegrityAlgorithm>
    const signed = await crypto.subtle.sign('HMAC', key.key, encodeUtf8(data))
    return { digest: encodeBase64url(new Uint8Array(signed)), salt: key.salt }
  } finally {
    zeroSecret(secret)
  }
}

/** Serializes, encrypts, and signs a value into an `Fe26.2` ticket string. */
export async function seal(object: unknown, password: password.Hash[string], options: SealOptions): Promise<string> {
  assertWebCrypto()
  if (!isObject(options)) throw new Error('Bad options')

  const now = readClock(options.localtimeOffsetMsec)
  const { encode } = options
  const ttl = options.ttl ?? 0
  if (!Number.isFinite(ttl) || Math.abs(ttl) >= 1e21) throw new Error('Bad options: ttl')
  if (encode != null && typeof encode !== 'function') throw new Error('Bad options: encode')

  const { id, encryption, integrity } = normalizePassword(password, true)
  try {
    if (id && !PASSWORD_ID_RE.test(id)) throw new Error('Invalid password id')
    const { encryption: encStep, integrity: intStep } = options
    if (!isObject(encStep) || !isObject(intStep)) throw new Error('Bad options')
    const encOpts = pickStepOptions(encStep)
    const intOpts = pickStepOptions(intStep)

    // Serialize before running crypto so unserializable payloads fail fast.
    const objectString = (encode ?? stringifyLossless)(object)
    if (typeof objectString !== 'string') throw new TypeError('Encoded value must be a string')
    if (!objectString.isWellFormed()) throw new TypeError('Encoded value must be a well-formed string')
    const plaintext = encodeUtf8(objectString)

    const encAlg = resolveAlgorithm(encOpts.algorithm, 'encryption')
    const intAlg = resolveAlgorithm(intOpts.algorithm, 'integrity')
    const getBaseKey = sharedPbkdf2BaseKey(encryption, integrity)

    const [encKey, intKey] = await Promise.all([
      deriveOrImportKey(encryption, encOpts, encAlg, ['encrypt'], getBaseKey) as Promise<Key<EncryptionAlgorithm>>,
      deriveOrImportKey(integrity, intOpts, intAlg, ['sign'], getBaseKey) as Promise<Key<IntegrityAlgorithm>>,
    ])

    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(cipherParams(encOpts.algorithm, encKey.iv), encKey.key, plaintext),
    )

    const expiration = ttl ? Math.floor(now + ttl) : ''
    const macBaseString = `${macPrefix}*${id}*${encKey.salt}*${encodeBase64url(encKey.iv)}*${encodeBase64url(encrypted)}*${expiration}`
    const signed = await crypto.subtle.sign('HMAC', intKey.key, encodeUtf8(macBaseString))
    return `${macBaseString}*${intKey.salt}*${encodeBase64url(new Uint8Array(signed))}`
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

/** Verifies, decrypts, and decodes an `Fe26.2` ticket string into its original value. */
export async function unseal(
  sealed: string,
  password: Password | password.Hash,
  options: SealOptions,
): Promise<unknown> {
  assertWebCrypto()
  if (!isObject(options)) throw new Error('Bad options')

  const now = readClock(options.localtimeOffsetMsec)
  const { decode } = options
  const timestampSkewSec = options.timestampSkewSec ?? 60
  if (!Number.isFinite(timestampSkewSec)) throw new Error('Bad options: timestampSkewSec')
  if (decode != null && typeof decode !== 'function') throw new Error('Bad options: decode')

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

    const getBaseKey = sharedPbkdf2BaseKey(integrity, encryption)
    const macKey = (await deriveOrImportKey(
      integrity,
      { ...intOpts, salt: hmacSalt },
      intAlg,
      ['verify'],
      getBaseKey,
    )) as Key<IntegrityAlgorithm>

    // Slice everything before `*<hmacSalt>*<hmacDigestB64>` (2 = the two `*` delimiters).
    const macBaseString = sealed.slice(0, sealed.length - hmacSalt.length - hmacDigestB64.length - 2)
    const valid = await crypto.subtle.verify('HMAC', macKey.key, tag, encodeUtf8(macBaseString))
    if (!valid) throw new Error('Bad hmac value')

    const iv = decodeBase64url(ivB64)
    const ciphertext = decodeBase64url(encryptedB64)
    const encKey = (await deriveOrImportKey(
      encryption,
      { ...encOpts, salt: encryptionSalt, iv },
      encAlg,
      ['decrypt'],
      getBaseKey,
    )) as Key<EncryptionAlgorithm>

    const decrypted = await crypto.subtle.decrypt(cipherParams(encOpts.algorithm, encKey.iv), encKey.key, ciphertext)
    return (decode ?? parseJson)(decodeUtf8(decrypted))
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}
