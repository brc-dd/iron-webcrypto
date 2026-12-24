import {
  type Bytes,
  decodeBase64url,
  decodeCanonicalBase64url,
  decodeUtf8,
  encodeBase64url,
  encodeHex,
  encodeUtf8,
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
} from './types.ts'
import { assertWebCrypto, copyBytes, isObject, jsonParse, losslessJsonStringify } from './utils.ts'

export type * from './types.ts'

type Mutable<T> = { -readonly [K in keyof T]: T[K] }

type TupleOf<L extends number, T, R extends unknown[] = []> = //
  R['length'] extends L ? R : TupleOf<L, T, [T, ...R]>

const MAX_UINT32 = 0xffff_ffff

/**
 * The default encryption and integrity settings.
 */
export const defaults: SealOptions = /* @__PURE__ */ Object.freeze({
  encryption: /* @__PURE__ */ Object.freeze({
    algorithm: 'aes-256-cbc',
    saltBits: 256,
    iterations: 1,
    minPasswordlength: 32,
  }),

  integrity: /* @__PURE__ */ Object.freeze({
    algorithm: 'sha256',
    saltBits: 256,
    iterations: 1,
    minPasswordlength: 32,
  }),

  ttl: 0,
  timestampSkewSec: 60,
  localtimeOffsetMsec: 0,
})

/**
 * Clones the options object.
 * @param options The options to clone.
 * @returns A mutable copy of the options.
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

/**
 * Configuration of each supported algorithm.
 */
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

/**
 * MAC normalization prefix.
 */
export const macPrefix = 'Fe26.2' // 'Fe26.' + macFormatVersion

/**
 * Generates cryptographically strong pseudorandom bits.
 * @param bits Number of bits to generate (must be a positive number).
 * @returns Uint8Array containing the random bits.
 *
 * @internal
 */
export function randomBits(bits: number): Uint8Array<ArrayBuffer> {
  assertWebCrypto()
  if (typeof bits !== 'number' || !Number.isFinite(bits) || bits < 1) {
    throw new Error('Invalid random bits count')
  }
  return crypto.getRandomValues(new Uint8Array(Math.ceil(bits / 8)))
}

interface ResolvedAlgorithm {
  readonly keyBits: number
  readonly ivBits: number | undefined
  readonly name: string
  readonly isHmac: boolean
}

function resolveAlgorithm(name: unknown, expected?: 'encryption' | 'integrity'): ResolvedAlgorithm {
  if (typeof name !== 'string' || !Object.hasOwn(algorithms, name)) {
    throw new Error('Unknown algorithm: ' + String(name))
  }
  const spec = algorithms[name as _Algorithm]
  const isHmac = spec.ivBits === undefined
  if ((expected === 'encryption' && isHmac) || (expected === 'integrity' && !isHmac)) {
    throw new Error('Unknown algorithm: ' + name)
  }
  return { ...spec, isHmac }
}

function validatePasswordStepOptions(options: GenerateKeyOptions): { iterations: number; minPasswordlength: number } {
  const { iterations, minPasswordlength } = options
  if (
    typeof iterations !== 'number' ||
    !Number.isSafeInteger(iterations) ||
    iterations < 1 ||
    iterations > MAX_UINT32
  ) {
    throw new Error('Bad options: iterations')
  }
  if (typeof minPasswordlength !== 'number' || !Number.isSafeInteger(minPasswordlength) || minPasswordlength < 0) {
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

function importPbkdf2BaseKey(password: string): Promise<CryptoKey> {
  const raw = encodeUtf8(password)
  try {
    return crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveKey'])
  } finally {
    raw.fill(0)
  }
}

async function deriveOrImportKey(
  secret: SecretMaterial,
  options: GenerateKeyOptions,
  usages: KeyUsage[],
  expected?: 'encryption' | 'integrity',
  getBaseKey?: () => Promise<CryptoKey>,
): Promise<Key> {
  assertWebCrypto()
  if (!isObject(options)) throw new Error('Bad options')

  const alg = resolveAlgorithm(options.algorithm, expected)
  const keyParams = alg.isHmac
    ? { name: 'HMAC', hash: alg.name, length: alg.keyBits }
    : { name: alg.name, length: alg.keyBits }

  let iv: Bytes | undefined
  if (options.iv !== undefined) {
    const copiedIv = copyBytes(options.iv)
    if (!copiedIv) throw new Error('Bad options: iv')
    iv = copiedIv
  } else if (alg.ivBits !== undefined) {
    iv = randomBits(alg.ivBits)
  }

  if (typeof secret === 'string') {
    const { iterations, minPasswordlength } = validatePasswordStepOptions(options)
    if (secret.length < minPasswordlength) {
      throw new Error('Password string too short (min ' + minPasswordlength + ' characters required)')
    }

    let salt = options.salt
    if (!salt) {
      if (!options.saltBits) throw new Error('Missing salt and saltBits options')
      salt = encodeHex(randomBits(options.saltBits))
    }

    const baseKey = await (getBaseKey ? getBaseKey() : importPbkdf2BaseKey(secret))
    const pbkdf2Params = { name: 'PBKDF2', salt: encodeUtf8(salt), iterations, hash: 'SHA-1' }
    const derivedKey = await crypto.subtle.deriveKey(pbkdf2Params, baseKey, keyParams, false, usages)

    return { key: derivedKey, iv, salt }
  }

  if (secret.length < alg.keyBits / 8) throw new Error('Key buffer (password) too small')
  const key = await crypto.subtle.importKey('raw', secret, keyParams, false, usages)
  return { key, iv, salt: '' }
}

/**
 * Generates a key from the password.
 * @param password The password string or buffer.
 * @param options Key generation options.
 * @returns The generated key and associated parameters.
 */
export async function generateKey(
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
): Promise<Key<EncryptionAlgorithm>>
export async function generateKey(
  password: Password,
  options: GenerateKeyOptions<IntegrityAlgorithm>,
): Promise<Key<IntegrityAlgorithm>>
export async function generateKey(password: Password, options: GenerateKeyOptions): Promise<Key> {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    const alg = resolveAlgorithm(options.algorithm)
    const usages: KeyUsage[] = alg.isHmac ? ['sign', 'verify'] : ['encrypt', 'decrypt']
    return await deriveOrImportKey(secret, options, usages)
  } finally {
    zeroSecret(secret)
  }
}

/**
 * @internal
 */
function getEncryptParams(
  algorithm: EncryptionAlgorithm,
  key: Key<EncryptionAlgorithm>,
  data: Uint8Array | string,
): [AesCbcParams | AesCtrParams, CryptoKey, Bytes] {
  const bytes = typeof data === 'string' ? encodeUtf8(data) : copyBytes(data)
  if (!bytes) throw new TypeError('Data must be a string or Uint8Array')
  return [
    algorithm === 'aes-128-ctr' ? { name: 'AES-CTR', counter: key.iv, length: 128 } : { name: 'AES-CBC', iv: key.iv },
    key.key,
    bytes,
  ]
}

/**
 * Encrypts data.
 * @param password The password string or buffer.
 * @param options Key generation options.
 * @param data The data string or buffer to encrypt.
 * @returns The encrypted data and associated key information.
 */
export async function encrypt(
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<{ encrypted: Uint8Array<ArrayBuffer>; key: Key<EncryptionAlgorithm> }> {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    resolveAlgorithm(options.algorithm, 'encryption')
    const key = (await deriveOrImportKey(
      secret,
      options,
      ['encrypt', 'decrypt'],
      'encryption',
    )) as Key<EncryptionAlgorithm>
    const encrypted = await crypto.subtle.encrypt(...getEncryptParams(options.algorithm, key, data))
    return { encrypted: new Uint8Array(encrypted), key }
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Decrypts data.
 * @param password The password string or buffer.
 * @param options Key generation options.
 * @param data The encrypted data to decrypt.
 * @returns The decrypted data string.
 */
export async function decrypt(
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<string> {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    resolveAlgorithm(options.algorithm, 'encryption')
    const key = (await deriveOrImportKey(
      secret,
      options,
      ['encrypt', 'decrypt'],
      'encryption',
    )) as Key<EncryptionAlgorithm>
    const decrypted = await crypto.subtle.decrypt(...getEncryptParams(options.algorithm, key, data))
    return decodeUtf8(decrypted)
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Calculates a HMAC digest.
 * @param password The password string or buffer.
 * @param options Key generation options.
 * @param data The data string to HMAC.
 * @returns The HMAC digest and associated key information.
 */
export async function hmacWithPassword(
  password: Password,
  options: GenerateKeyOptions<IntegrityAlgorithm>,
  data: string,
): Promise<HmacResult> {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    resolveAlgorithm(options.algorithm, 'integrity')
    const key = (await deriveOrImportKey(secret, options, ['sign', 'verify'], 'integrity')) as Key<IntegrityAlgorithm>
    const signed = await crypto.subtle.sign('HMAC', key.key, encodeUtf8(data))
    return { digest: encodeBase64url(signed), salt: key.salt }
  } finally {
    zeroSecret(secret)
  }
}

interface SnapshottedPassword {
  readonly id: string
  readonly encryption: SecretMaterial
  readonly integrity: SecretMaterial
}

/**
 * Normalizes and snapshots a password parameter synchronously before any `await`.
 */
function normalizePassword(raw: unknown): SnapshottedPassword {
  let id: unknown
  let encRaw: unknown
  let intRaw: unknown

  if (typeof raw === 'string' || raw instanceof Uint8Array) {
    encRaw = raw
    intRaw = raw
  } else if (isObject(raw)) {
    id = raw.id
    if (raw.secret != null) {
      encRaw = raw.secret
      intRaw = raw.secret
    } else {
      encRaw = raw.encryption
      intRaw = raw.integrity
    }
  } else {
    throw new Error('Empty password')
  }

  const encryption = snapshotSecret(encRaw)
  let integrity: SecretMaterial
  try {
    integrity = snapshotSecret(intRaw)
  } catch (err) {
    zeroSecret(encryption)
    throw err
  }

  if (id !== undefined && typeof id !== 'string') {
    zeroSecret(encryption)
    zeroSecret(integrity)
    throw new Error('Invalid password id')
  }

  return { id: id ?? '', encryption, integrity }
}

function getNow(offset: unknown): number {
  if (offset === undefined) return Date.now()
  if (typeof offset !== 'number' || !Number.isFinite(offset)) throw new Error('Bad options: localtimeOffsetMsec')
  return Math.floor(Date.now() + offset)
}

/**
 * Serializes, encrypts, and signs an object into an iron protocol string.
 * @param object The object to seal.
 * @param password The password to use for sealing.
 * @param options The sealing options.
 * @returns The sealed string.
 */
export async function seal(object: unknown, password: password.Hash[string], options: SealOptions): Promise<string> {
  assertWebCrypto()
  if (!isObject(options)) throw new Error('Bad options')

  const now = getNow(options.localtimeOffsetMsec)
  const { ttl, encode, encryption: encOpts, integrity: intOpts } = options
  if (typeof ttl !== 'number' || !Number.isSafeInteger(ttl) || ttl < 0) throw new Error('Bad options: ttl')
  if (encode !== undefined && typeof encode !== 'function') throw new Error('Bad options: encode')

  const { id, encryption, integrity } = normalizePassword(password)
  try {
    if (id && !/^\w+$/.test(id)) throw new Error('Invalid password id')
    if (!isObject(encOpts) || !isObject(intOpts)) throw new Error('Bad options')

    // Serialize before running crypto so unserializable payloads fail fast (matching v2.0.0 behavior).
    const objectString = (encode ?? losslessJsonStringify)(object)

    resolveAlgorithm(encOpts.algorithm, 'encryption')
    resolveAlgorithm(intOpts.algorithm, 'integrity')

    // Share one PBKDF2 base key when both steps use the same string password, and derive both keys concurrently.
    let sharedBaseKey: Promise<CryptoKey> | undefined
    const getBaseKey =
      typeof encryption === 'string' && encryption === integrity
        ? () => (sharedBaseKey ??= importPbkdf2BaseKey(encryption))
        : undefined

    const [encKey, intKey] = await Promise.all([
      deriveOrImportKey(encryption, encOpts, ['encrypt'], 'encryption', getBaseKey) as Promise<
        Key<EncryptionAlgorithm>
      >,
      deriveOrImportKey(integrity, intOpts, ['sign'], 'integrity', getBaseKey) as Promise<Key<IntegrityAlgorithm>>,
    ])

    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(...getEncryptParams(encOpts.algorithm, encKey, objectString)),
    )

    const expiration = ttl ? now + ttl : ''
    const macBaseString = //
      macPrefix +
      '*' +
      id +
      '*' +
      encKey.salt +
      '*' +
      encodeBase64url(encKey.iv) +
      '*' +
      encodeBase64url(encrypted) +
      '*' +
      expiration

    const signed = await crypto.subtle.sign('HMAC', intKey.key, encodeUtf8(macBaseString))
    return macBaseString + '*' + intKey.salt + '*' + encodeBase64url(signed)
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

/**
 * Verifies, decrypts, and reconstructs an object from an iron protocol string.
 * @param sealed The sealed string.
 * @param password The password to use for unsealing.
 * @param options The unsealing options.
 * @returns The unsealed object.
 */
export async function unseal(
  sealed: string,
  password: Password | password.Hash,
  options: SealOptions,
): Promise<unknown> {
  assertWebCrypto()
  if (!isObject(options)) throw new Error('Bad options')

  const now = getNow(options.localtimeOffsetMsec)
  const { timestampSkewSec, decode, encryption: encOpts, integrity: intOpts } = options
  if (typeof timestampSkewSec !== 'number' || !Number.isFinite(timestampSkewSec)) {
    throw new Error('Bad options: timestampSkewSec')
  }
  if (decode !== undefined && typeof decode !== 'function') throw new Error('Bad options: decode')

  const parts = typeof sealed === 'string' ? sealed.split('*', 9) : []
  if (parts.length !== 8) throw new Error('Incorrect number of sealed components')

  const [prefix, passwordId, encryptionSalt, ivB64, encryptedB64, expiration, hmacSalt, hmacDigestB64] =
    parts as TupleOf<8, string>

  if (prefix !== macPrefix) throw new Error('Wrong mac prefix')

  if (expiration) {
    if (!/^[1-9]\d*$/.test(expiration)) throw new Error('Invalid expiration')
    const exp = Number.parseInt(expiration, 10)
    if (exp <= now - timestampSkewSec * 1000) throw new Error('Expired seal')
  }

  let rawPass: password.Hash[string] | undefined
  if (typeof password === 'string' || password instanceof Uint8Array) {
    rawPass = password
  } else if (isObject(password)) {
    const passwordIdKey = passwordId || 'default'
    if (!Object.hasOwn(password, passwordIdKey) || !password[passwordIdKey]) {
      throw new Error('Cannot find password: ' + passwordIdKey)
    }
    rawPass = password[passwordIdKey]
  }

  const { encryption, integrity } = normalizePassword(rawPass)
  try {
    if (!isObject(encOpts) || !isObject(intOpts)) throw new Error('Bad options')
    resolveAlgorithm(intOpts.algorithm, 'integrity')
    resolveAlgorithm(encOpts.algorithm, 'encryption')

    // Raw integrity keys bypass PBKDF2 and ignore hmacSalt (which is outside the HMAC); require it to be empty.
    if (typeof integrity !== 'string' && hmacSalt !== '') throw new Error('Bad hmac value')

    const tag = decodeCanonicalBase64url(hmacDigestB64)
    if (!tag || tag.length !== 32) throw new Error('Bad hmac value')

    let sharedBaseKey: Promise<CryptoKey> | undefined
    const getBaseKey =
      typeof integrity === 'string' && integrity === encryption
        ? () => (sharedBaseKey ??= importPbkdf2BaseKey(integrity))
        : undefined

    const macKey = (await deriveOrImportKey(
      integrity,
      { ...intOpts, salt: hmacSalt },
      ['verify'],
      'integrity',
      getBaseKey,
    )) as Key<IntegrityAlgorithm>

    const macBaseString = //
      prefix + '*' + passwordId + '*' + encryptionSalt + '*' + ivB64 + '*' + encryptedB64 + '*' + expiration

    const valid = await crypto.subtle.verify('HMAC', macKey.key, tag, encodeUtf8(macBaseString))
    if (!valid) throw new Error('Bad hmac value')

    const iv = decodeBase64url(ivB64)
    const ciphertext = decodeBase64url(encryptedB64)

    const encKey = (await deriveOrImportKey(
      encryption,
      { ...encOpts, salt: encryptionSalt, iv },
      ['decrypt'],
      'encryption',
      getBaseKey,
    )) as Key<EncryptionAlgorithm>

    const decrypted = await crypto.subtle.decrypt(...getEncryptParams(encOpts.algorithm, encKey, ciphertext))
    const decryptedString = decodeUtf8(decrypted)

    return (decode ?? jsonParse)(decryptedString)
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}
