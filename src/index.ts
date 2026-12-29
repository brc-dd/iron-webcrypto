import {
  type Bytes,
  decodeBase64url,
  decodeCanonicalBase64url,
  decodeUtf8,
  encodeBase64url,
  encodeHex,
  encodeUtf8,
  lossyDecodeUtf8,
} from './encoding.ts'
import type {
  _Algorithm,
  Algorithms,
  EncryptionAlgorithm,
  GenerateKeyOptions,
  HmacResult,
  IntegrityAlgorithm,
  Key,
  Password,
  password,
  SealOptions,
  SealOptionsSub,
} from './types.ts'
import { assertWebCrypto, copyBytes, isObject, isUint8Array, jsonParse, losslessJsonStringify } from './utils.ts'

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

const MAX_UINT32 = 0xffff_ffff

/** The default encryption and integrity settings. */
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

/**
 * Clones the options object into a mutable copy.
 *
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

/** Configuration of each supported algorithm. */
export const algorithms: Algorithms = /* @__PURE__ */ Object.freeze({
  'aes-128-ctr': /* @__PURE__ */ Object.freeze({ keyBits: 128, ivBits: 128, name: 'AES-CTR' }),
  'aes-256-cbc': /* @__PURE__ */ Object.freeze({ keyBits: 256, ivBits: 128, name: 'AES-CBC' }),
  'sha256': /* @__PURE__ */ Object.freeze({ keyBits: 256, ivBits: undefined, name: 'SHA-256' }),
})

/**
 * MAC normalization format version.
 * Prevents comparison of MAC values generated with different normalized string formats.
 */
export const macFormatVersion = '2'

/** MAC normalization prefix. */
export const macPrefix = 'Fe26.2'

function randomBytes(bits: number): Bytes {
  if (!Number.isFinite(bits) || bits < 1) {
    throw new Error('Invalid random bits count')
  }
  return crypto.getRandomValues(new Uint8Array(Math.ceil(bits / 8)))
}

/**
 * Generates cryptographically strong pseudorandom bits (rounded up to whole bytes).
 * @param bits Finite number >= 1.
 *
 * @internal
 */
export function randomBits(bits: number): Uint8Array<ArrayBuffer> {
  assertWebCrypto()
  return randomBytes(bits)
}

interface ResolvedAlgorithm {
  readonly keyBits: number
  readonly ivBits: number | undefined
  readonly name: string
  readonly isHmac: boolean
}

function resolveAlgorithm(name: unknown, expected?: 'encryption' | 'integrity'): ResolvedAlgorithm {
  if (typeof name !== 'string' || !Object.hasOwn(algorithms, name)) {
    throw new Error(`Unknown algorithm: ${String(name)}`)
  }
  const spec = algorithms[name as _Algorithm]
  const isHmac = spec.ivBits === undefined
  if ((expected === 'encryption' && isHmac) || (expected === 'integrity' && !isHmac)) {
    throw new Error(`Unknown algorithm: ${name}`)
  }
  return { ...spec, isHmac }
}

function validatePasswordStepOptions(options: GenerateKeyOptions): { iterations: number; minPasswordlength: number } {
  const { iterations } = options
  const minPasswordlength = options.minPasswordlength ?? 0
  if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > MAX_UINT32) {
    throw new Error('Bad options: iterations')
  }
  if (!Number.isSafeInteger(minPasswordlength) || minPasswordlength < 0) {
    throw new Error('Bad options: minPasswordlength')
  }
  return { iterations, minPasswordlength }
}

type SecretMaterial = string | Bytes

function snapshotSecret(password: unknown): SecretMaterial {
  if (typeof password === 'string') {
    if (password.length === 0) throw new Error('Empty password')
    return password
  }
  const copied = copyBytes(password)
  if (!copied || copied.length === 0) throw new Error('Empty password')
  return copied
}

function zeroSecret(secret: SecretMaterial): void {
  if (typeof secret !== 'string') secret.fill(0)
}

// Do not zero the encoded password after importKey: some WebCrypto implementations (e.g. webcrypto-core 1.7.x in
// Next.js 12.2-13.4.4 edge runtimes) retain a view of the imported buffer rather than copying it.
function importPbkdf2BaseKey(password: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', encodeUtf8(password), 'PBKDF2', false, ['deriveKey'])
}

function sharedPbkdf2BaseKey(a: SecretMaterial, b: SecretMaterial): (() => Promise<CryptoKey>) | undefined {
  if (typeof a !== 'string' || a !== b) return undefined
  let shared: Promise<CryptoKey> | undefined
  return () => (shared ??= importPbkdf2BaseKey(a))
}

async function deriveOrImportKey(
  secret: SecretMaterial,
  options: GenerateKeyOptions,
  alg: ResolvedAlgorithm,
  usages: KeyUsage[],
  getBaseKey?: () => Promise<CryptoKey>,
  requireParams = false,
): Promise<Key> {
  const keyParams = alg.isHmac
    ? { name: 'HMAC', hash: alg.name, length: alg.keyBits }
    : { name: alg.name, length: alg.keyBits }

  let iv: Bytes | undefined
  const { iv: optIv } = options
  if (optIv != null) {
    const copiedIv = copyBytes(optIv)
    if (!copiedIv) throw new Error('Bad options: iv')
    iv = copiedIv
  } else if (alg.ivBits !== undefined) {
    if (requireParams) throw new Error('Missing iv')
    iv = randomBytes(alg.ivBits)
  }

  if (typeof secret === 'string') {
    const { iterations, minPasswordlength } = validatePasswordStepOptions(options)
    if (secret.length < minPasswordlength) {
      throw new Error(`Password string too short (min ${minPasswordlength} characters required)`)
    }

    let { salt = '' } = options
    if (!salt) {
      if (requireParams) throw new Error('Missing salt')
      const { saltBits = 0 } = options
      if (!saltBits) throw new Error('Missing salt and saltBits options')
      salt = encodeHex(randomBytes(saltBits))
    }

    const baseKey = await (getBaseKey ? getBaseKey() : importPbkdf2BaseKey(secret))
    const pbkdf2Params = { name: 'PBKDF2', salt: encodeUtf8(salt), iterations, hash: 'SHA-1' }
    const derivedKey = await crypto.subtle.deriveKey(pbkdf2Params, baseKey, keyParams, false, usages)

    return { key: derivedKey, iv, salt }
  }

  if (secret.length < alg.keyBits / 8) throw new Error('Key buffer (password) too small')
  // Omit `length` for raw HMAC imports so keys longer than 32 bytes use all their bytes instead of throwing.
  const importParams = alg.isHmac ? { name: 'HMAC', hash: alg.name } : keyParams
  const key = await crypto.subtle.importKey('raw', secret, importParams, false, usages)
  return { key, iv, salt: '' }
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

function cipherParams(algorithm: EncryptionAlgorithm, iv: Bytes): AesCbcParams | AesCtrParams {
  return algorithm === 'aes-128-ctr' ? { name: 'AES-CTR', counter: iv, length: 128 } : { name: 'AES-CBC', iv }
}

function toDataBytes(data: Uint8Array | string): Bytes {
  if (typeof data === 'string') {
    if (!data.isWellFormed()) throw new TypeError('Data must be a well-formed string')
    return encodeUtf8(data)
  }
  const bytes = copyBytes(data)
  if (!bytes) throw new TypeError('Data must be a string or Uint8Array')
  return bytes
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
 * Always verify an HMAC over IV and ciphertext before calling `decrypt()`, or use {@link seal} / {@link unseal}.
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
    return lossyDecodeUtf8(decrypted)
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Calculates an unpadded base64url HMAC digest and returns `{ digest, salt }`.
 * `data` must be a well-formed UTF-16 string.
 */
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

interface SnapshottedPassword {
  readonly id: string
  readonly encryption: SecretMaterial
  readonly integrity: SecretMaterial
}

function normalizePassword(raw: unknown, readId: boolean): SnapshottedPassword {
  if (typeof raw === 'string' || isUint8Array(raw)) {
    const single = snapshotSecret(raw)
    return { id: '', encryption: single, integrity: single }
  }
  if (!isObject(raw)) throw new Error('Empty password')

  const id = readId ? raw.id : undefined
  if (id !== undefined && typeof id !== 'string') throw new Error('Invalid password id')

  const { secret } = raw
  if (secret != null) {
    const single = snapshotSecret(secret)
    return { id: id ?? '', encryption: single, integrity: single }
  }

  const encryption = snapshotSecret(raw.encryption)
  try {
    return { id: id ?? '', encryption, integrity: snapshotSecret(raw.integrity) }
  } catch (err) {
    zeroSecret(encryption)
    throw err
  }
}

function pickStepOptions<Algorithm extends _Algorithm>(step: SealOptionsSub<Algorithm>): GenerateKeyOptions<Algorithm> {
  return {
    algorithm: step.algorithm,
    saltBits: step.saltBits,
    iterations: step.iterations,
    minPasswordlength: step.minPasswordlength,
    salt: undefined,
    iv: undefined,
  }
}

function getNow(offset: unknown): number {
  if (offset == null) return Date.now()
  if (typeof offset !== 'number' || !Number.isFinite(offset)) throw new Error('Bad options: localtimeOffsetMsec')
  return Math.floor(Date.now() + offset)
}

/** Serializes, encrypts, and signs a value into an `Fe26.2` ticket string. */
export async function seal(object: unknown, password: password.Hash[string], options: SealOptions): Promise<string> {
  assertWebCrypto()
  if (!isObject(options)) throw new Error('Bad options')

  const now = getNow(options.localtimeOffsetMsec)
  const { encode } = options
  const ttl = options.ttl ?? 0
  if (!Number.isFinite(ttl) || Math.abs(ttl) >= 1e21) throw new Error('Bad options: ttl')
  if (encode != null && typeof encode !== 'function') throw new Error('Bad options: encode')

  const { id, encryption, integrity } = normalizePassword(password, true)
  try {
    if (id && !/^\w+$/.test(id)) throw new Error('Invalid password id')
    const { encryption: encStep, integrity: intStep } = options
    if (!isObject(encStep) || !isObject(intStep)) throw new Error('Bad options')
    const encOpts = pickStepOptions(encStep)
    const intOpts = pickStepOptions(intStep)

    // Serialize before running crypto so unserializable payloads fail fast.
    const objectString = (encode ?? losslessJsonStringify)(object)
    if (typeof objectString !== 'string') throw new TypeError('Encoded value must be a string')
    if (!objectString.isWellFormed()) throw new TypeError('Encoded value must be a well-formed string')
    const plaintext = encodeUtf8(objectString)

    const encAlg = resolveAlgorithm(encOpts.algorithm, 'encryption')
    const intAlg = resolveAlgorithm(intOpts.algorithm, 'integrity')

    // Share one PBKDF2 base key when both steps use the same string password, and derive both keys concurrently.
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

  const now = getNow(options.localtimeOffsetMsec)
  const { decode } = options
  const timestampSkewSec = options.timestampSkewSec ?? 60
  if (!Number.isFinite(timestampSkewSec)) {
    throw new Error('Bad options: timestampSkewSec')
  }
  if (decode != null && typeof decode !== 'function') throw new Error('Bad options: decode')

  const parts = typeof sealed === 'string' ? sealed.split('*', 9) : []
  if (parts.length !== 8) throw new Error('Incorrect number of sealed components')

  const [prefix, passwordId, encryptionSalt, ivB64, encryptedB64, expiration, hmacSalt, hmacDigestB64] =
    parts as SealedParts

  if (prefix !== macPrefix) throw new Error('Wrong mac prefix')

  if (expiration) {
    if (!/^[1-9]\d*$/.test(expiration)) throw new Error('Invalid expiration')
    const exp = Number.parseInt(expiration, 10)
    if (exp <= now - timestampSkewSec * 1000) throw new Error('Expired seal')
  }

  let rawPass: password.Hash[string] | undefined
  if (typeof password === 'string' || isUint8Array(password)) {
    rawPass = password
  } else if (isObject(password)) {
    const passwordIdKey = passwordId || 'default'
    const entry = Object.hasOwn(password, passwordIdKey) ? password[passwordIdKey] : undefined
    if (!entry) {
      if (!/^\w+$/.test(passwordIdKey)) throw new Error('Cannot find password: [invalid]')
      const label = passwordIdKey.length > 64 ? `${passwordIdKey.slice(0, 64)}...` : passwordIdKey
      throw new Error(`Cannot find password: ${label}`)
    }
    rawPass = entry
  }

  const { encryption, integrity } = normalizePassword(rawPass, false)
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
    if (!tag || tag.length !== 32) throw new Error('Bad hmac value')

    const getBaseKey = sharedPbkdf2BaseKey(integrity, encryption)

    const macKey = (await deriveOrImportKey(
      integrity,
      { ...intOpts, salt: hmacSalt },
      intAlg,
      ['verify'],
      getBaseKey,
    )) as Key<IntegrityAlgorithm>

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
    const decryptedString = decodeUtf8(decrypted)

    return (decode ?? jsonParse)(decryptedString)
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}
