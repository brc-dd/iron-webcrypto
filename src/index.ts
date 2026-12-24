import type { _Crypto } from './_crypto.ts'
import {
  type Bytes,
  copyBytes,
  decodeCanonicalBase64url,
  decodeUtf8Fatal,
  encodeHex,
  hasOwn,
  isObject,
  timingSafeEqual,
  utf8Encoder,
} from './internal.ts'
import type {
  _Algorithm,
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
import { base64urlDecode, base64urlEncode, bufferToString } from './utils.ts'

// re-export all types and utilities
export type * from './types.ts'
export * from './utils.ts'

const MAX_UINT32 = 0xffff_ffff

/**
 * The default encryption and integrity settings.
 */
export const defaults: SealOptions = {
  encryption: { saltBits: 256, algorithm: 'aes-256-cbc', iterations: 1, minPasswordlength: 32 },
  integrity: { saltBits: 256, algorithm: 'sha256', iterations: 1, minPasswordlength: 32 },
  ttl: 0,
  timestampSkewSec: 60,
  localtimeOffsetMsec: 0,
}

/**
 * Clones the options object.
 * @param options The options object to clone
 * @returns A new options object
 */
export const clone = (options: SealOptions): SealOptions => ({
  ...options,
  encryption: { ...options.encryption },
  integrity: { ...options.integrity },
})

/**
 * Configuration of each supported algorithm.
 */
export const algorithms: {
  readonly 'aes-128-ctr': { readonly keyBits: 128; readonly ivBits: 128; readonly name: 'AES-CTR' }
  readonly 'aes-256-cbc': { readonly keyBits: 256; readonly ivBits: 128; readonly name: 'AES-CBC' }
  readonly sha256: { readonly keyBits: 256; readonly name: 'SHA-256' }
} = /* @__PURE__ */ Object.freeze({
  'aes-128-ctr': /* @__PURE__ */ Object.freeze({ keyBits: 128, ivBits: 128, name: 'AES-CTR' }),
  'aes-256-cbc': /* @__PURE__ */ Object.freeze({ keyBits: 256, ivBits: 128, name: 'AES-CBC' }),
  sha256: /* @__PURE__ */ Object.freeze({ keyBits: 256, name: 'SHA-256' }),
})

/**
 * MAC normalization format version.
 */
export const macFormatVersion = '2'

/**
 * MAC normalization prefix.
 */
export const macPrefix = 'Fe26.2' // `Fe26.${macFormatVersion}`

/**
 * Generates cryptographically strong pseudorandom bytes.
 */
const randomBytes = (_crypto: _Crypto, size: number): Bytes => {
  const bytes = new Uint8Array(size)
  _crypto.getRandomValues(bytes)
  return bytes
}

/**
 * Generate cryptographically strong pseudorandom bits.
 * @param _crypto Custom WebCrypto implementation
 * @param bits Number of bits to generate
 * @returns Buffer
 */
export const randomBits = (_crypto: _Crypto, bits: number): Uint8Array => {
  if (typeof bits !== 'number' || !Number.isFinite(bits) || bits < 1) {
    throw new Error('Invalid random bits count')
  }
  const bytes = Math.ceil(bits / 8)
  return randomBytes(_crypto, bytes)
}

interface ResolvedAlgorithm {
  readonly keyBits: number
  readonly ivBits: number | undefined
  readonly name: string
  readonly isHmac: boolean
}

function resolveAlgorithm(name: unknown, expected?: 'encryption' | 'integrity'): ResolvedAlgorithm {
  if (typeof name !== 'string' || !hasOwn(algorithms, name)) {
    throw new Error(`Unknown algorithm: ${String(name)}`)
  }
  const spec = algorithms[name as _Algorithm]
  const isHmac = !('ivBits' in spec)
  if ((expected === 'encryption' && isHmac) || (expected === 'integrity' && !isHmac)) {
    throw new Error(`Unknown algorithm: ${name}`)
  }
  return { keyBits: spec.keyBits, ivBits: 'ivBits' in spec ? spec.ivBits : undefined, name: spec.name, isHmac }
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

function importPbkdf2BaseKey(_crypto: _Crypto, password: string, useDeriveKey: boolean): Promise<CryptoKey> {
  const raw = utf8Encoder.encode(password)
  try {
    return _crypto.subtle.importKey('raw', raw, { name: 'PBKDF2' }, false, [useDeriveKey ? 'deriveKey' : 'deriveBits'])
  } finally {
    raw.fill(0)
  }
}

async function deriveOrImportKey(
  _crypto: _Crypto,
  secret: SecretMaterial,
  options: GenerateKeyOptions,
  usages: KeyUsage[],
  expected?: 'encryption' | 'integrity',
  getBaseKey?: () => Promise<CryptoKey>,
): Promise<Key> {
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
    iv = randomBytes(_crypto, Math.ceil(alg.ivBits / 8))
  }

  if (typeof secret === 'string') {
    const { iterations, minPasswordlength } = validatePasswordStepOptions(options)
    if (secret.length < minPasswordlength) {
      throw new Error(`Password string too short (min ${minPasswordlength} characters required)`)
    }

    let { salt = '' } = options
    if (!salt) {
      const { saltBits = 0 } = options
      if (!saltBits) throw new Error('Missing salt and saltBits options')
      salt = encodeHex(randomBits(_crypto, saltBits))
    }

    const useDeriveKey = typeof _crypto.subtle.deriveKey === 'function'
    const baseKey = await (getBaseKey ? getBaseKey() : importPbkdf2BaseKey(_crypto, secret, useDeriveKey))
    const pbkdf2Params = { name: 'PBKDF2', hash: 'SHA-1', salt: utf8Encoder.encode(salt), iterations }

    let derivedKey: CryptoKey
    if (useDeriveKey) {
      derivedKey = await _crypto.subtle.deriveKey!(pbkdf2Params, baseKey, keyParams, false, usages)
    } else {
      const bits = new Uint8Array(await _crypto.subtle.deriveBits(pbkdf2Params, baseKey, alg.keyBits))
      try {
        derivedKey = await _crypto.subtle.importKey('raw', bits, keyParams, false, usages)
      } finally {
        bits.fill(0)
      }
    }

    return { key: derivedKey, salt, iv } as Key
  }

  if (secret.length < alg.keyBits / 8) throw new Error('Key buffer (password) too small')
  const key = await _crypto.subtle.importKey('raw', secret, keyParams, false, usages)
  return { key, salt: '', iv } as Key
}

/**
 * Generates a key from the password.
 * @param _crypto Custom WebCrypto implementation
 * @param password A password string or buffer key
 * @param options Object used to customize the key derivation algorithm
 * @returns An object with keys: key, salt, iv
 */
export const generateKey = async (_crypto: _Crypto, password: Password, options: GenerateKeyOptions): Promise<Key> => {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    const alg = resolveAlgorithm(options.algorithm)
    const usages: KeyUsage[] = alg.isHmac ? ['sign', 'verify'] : ['encrypt', 'decrypt']
    return await deriveOrImportKey(_crypto, secret, options, usages)
  } finally {
    zeroSecret(secret)
  }
}

/**
 * @internal
 */
const getEncryptParams = (
  algorithm: EncryptionAlgorithm,
  key: Key,
  data: Uint8Array | string,
): [AesCbcParams | AesCtrParams, CryptoKey, Bytes] => {
  const iv = copyBytes(key.iv)
  if (!iv) throw new TypeError('Key IV must be a Uint8Array')
  const bytes = typeof data === 'string' ? utf8Encoder.encode(data) : copyBytes(data)
  if (!bytes) throw new TypeError('Data must be a string or Uint8Array')
  return [
    algorithm === 'aes-128-ctr'
      ? ({ name: 'AES-CTR', counter: iv, length: 128 } satisfies AesCtrParams)
      : ({ name: 'AES-CBC', iv } satisfies AesCbcParams),
    key.key,
    bytes,
  ]
}

/**
 * Encrypts data.
 * @param _crypto Custom WebCrypto implementation
 * @param password A password string or buffer key
 * @param options Object used to customize the key derivation algorithm
 * @param data String to encrypt
 * @returns An object with keys: encrypted, key
 */
export const encrypt = async (
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: string,
): Promise<{ encrypted: Uint8Array; key: Key }> => {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    resolveAlgorithm(options.algorithm, 'encryption')
    const key = await deriveOrImportKey(_crypto, secret, options, ['encrypt', 'decrypt'], 'encryption')
    const encrypted = await _crypto.subtle.encrypt(...getEncryptParams(options.algorithm, key, data))
    return { encrypted: new Uint8Array(encrypted), key }
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Decrypts data.
 * @param _crypto Custom WebCrypto implementation
 * @param password A password string or buffer key
 * @param options Object used to customize the key derivation algorithm
 * @param data Buffer to decrypt
 * @returns Decrypted string
 */
export const decrypt = async (
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<string> => {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    resolveAlgorithm(options.algorithm, 'encryption')
    const key = await deriveOrImportKey(_crypto, secret, options, ['encrypt', 'decrypt'], 'encryption')
    const decrypted = await _crypto.subtle.decrypt(...getEncryptParams(options.algorithm, key, data))
    return bufferToString(new Uint8Array(decrypted))
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Calculates a HMAC digest.
 * @param _crypto Custom WebCrypto implementation
 * @param password A password string or buffer key
 * @param options Object used to customize the key derivation algorithm
 * @param data String to calculate the HMAC over
 * @returns An object with keys: digest, salt
 */
export const hmacWithPassword = async (
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<IntegrityAlgorithm>,
  data: string,
): Promise<HMacResult> => {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    resolveAlgorithm(options.algorithm, 'integrity')
    const key = await deriveOrImportKey(_crypto, secret, options, ['sign', 'verify'], 'integrity')
    const signed = await _crypto.subtle.sign({ name: 'HMAC' }, key.key, utf8Encoder.encode(data))
    return { digest: base64urlEncode(new Uint8Array(signed)), salt: key.salt }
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
const normalizePassword = (raw: unknown): SnapshottedPassword => {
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
 * Serializes, encrypts, and signs objects into an iron protocol string.
 * @param _crypto Custom WebCrypto implementation
 * @param object Data being sealed
 * @param password A string, buffer or object
 * @param options Object used to customize the key derivation algorithm
 * @returns Iron sealed string
 */
export const seal = async (
  _crypto: _Crypto,
  object: unknown,
  password: RawPassword,
  options: SealOptions,
): Promise<string> => {
  if (!password) throw new Error('Empty password')
  if (!isObject(options)) throw new Error('Bad options')

  const now = getNow(options.localtimeOffsetMsec)
  const { ttl, encryption: encOpts, integrity: intOpts } = options
  if (typeof ttl !== 'number' || !Number.isSafeInteger(ttl) || ttl < 0) throw new Error('Bad options: ttl')

  // Serialize before password validation so cyclic objects fail fast (matching v1.2.1 behavior).
  const objectString = JSON.stringify(object)

  const { id, encryption, integrity } = normalizePassword(password)
  try {
    if (id && !/^\w+$/.test(id)) throw new Error('Invalid password id')
    if (!isObject(encOpts) || !isObject(intOpts)) throw new Error('Bad options')

    resolveAlgorithm(encOpts.algorithm, 'encryption')
    resolveAlgorithm(intOpts.algorithm, 'integrity')

    const useDeriveKey = typeof _crypto.subtle.deriveKey === 'function'
    let sharedBaseKey: Promise<CryptoKey> | undefined
    const getBaseKey =
      typeof encryption === 'string' && encryption === integrity
        ? () => {
            if (!sharedBaseKey) sharedBaseKey = importPbkdf2BaseKey(_crypto, encryption, useDeriveKey)
            return sharedBaseKey
          }
        : undefined

    const [encKey, intKey] = await Promise.all([
      deriveOrImportKey(_crypto, encryption, encOpts, ['encrypt'], 'encryption', getBaseKey),
      deriveOrImportKey(_crypto, integrity, intOpts, ['sign'], 'integrity', getBaseKey),
    ])

    const encrypted = new Uint8Array(
      await _crypto.subtle.encrypt(...getEncryptParams(encOpts.algorithm, encKey, objectString)),
    )

    const encryptedB64 = base64urlEncode(encrypted)
    const iv = base64urlEncode(encKey.iv)
    const expiration = ttl ? now + ttl : ''
    const macBaseString = `${macPrefix}*${id}*${encKey.salt}*${iv}*${encryptedB64}*${expiration}`

    const signed = await _crypto.subtle.sign({ name: 'HMAC' }, intKey.key, utf8Encoder.encode(macBaseString))
    return `${macBaseString}*${intKey.salt}*${base64urlEncode(new Uint8Array(signed))}`
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

/**
 * Verifies, decrypts, and reconstruct an iron protocol string into an object.
 * @param _crypto Custom WebCrypto implementation
 * @param sealed The iron protocol string generated with seal()
 * @param password A string, buffer, or object
 * @param options Object used to customize the key derivation algorithm
 * @returns The verified decrypted object (can be null)
 */
export const unseal = async (
  _crypto: _Crypto,
  sealed: string,
  password: Password | password.Hash,
  options: SealOptions,
): Promise<unknown> => {
  if (!password) throw new Error('Empty password')
  if (!isObject(options)) throw new Error('Bad options')

  const now = getNow(options.localtimeOffsetMsec)
  const { timestampSkewSec, encryption: encOpts, integrity: intOpts } = options
  if (typeof timestampSkewSec !== 'number' || !Number.isFinite(timestampSkewSec)) {
    throw new Error('Bad options: timestampSkewSec')
  }

  const parts = typeof sealed === 'string' ? sealed.split('*', 9) : []
  if (parts.length !== 8) throw new Error('Incorrect number of sealed components')

  const prefix = parts[0]!
  const rawPasswordId = parts[1]!
  const encryptionSalt = parts[2]!
  const encryptionIv = parts[3]!
  const encryptedB64 = parts[4]!
  const expiration = parts[5]!
  const hmacSalt = parts[6]!
  const hmac = parts[7]!
  const macBaseString = `${prefix}*${rawPasswordId}*${encryptionSalt}*${encryptionIv}*${encryptedB64}*${expiration}`

  if (macPrefix !== prefix) throw new Error('Wrong mac prefix')

  if (expiration) {
    if (!/^\d+$/.test(expiration)) throw new Error('Invalid expiration')
    const exp = Number.parseInt(expiration, 10)
    if (exp <= now - timestampSkewSec * 1000) throw new Error('Expired seal')
  }

  const passwordId = rawPasswordId || 'default'
  let rawPass: unknown

  if (typeof password === 'string' || password instanceof Uint8Array) {
    rawPass = password
  } else if (isObject(password)) {
    if (!hasOwn(password, passwordId) || !password[passwordId]) {
      throw new Error(`Cannot find password: ${passwordId}`)
    }
    rawPass = password[passwordId]
  } else {
    throw new Error('Empty password')
  }

  const { encryption, integrity } = normalizePassword(rawPass)
  try {
    if (!isObject(encOpts) || !isObject(intOpts)) throw new Error('Bad options')
    resolveAlgorithm(intOpts.algorithm, 'integrity')
    resolveAlgorithm(encOpts.algorithm, 'encryption')

    // Raw integrity keys bypass PBKDF2 and ignore hmacSalt (which is outside the HMAC); require it to be empty.
    if (typeof integrity !== 'string' && hmacSalt !== '') throw new Error('Bad hmac value')

    const tag = decodeCanonicalBase64url(hmac)
    if (!tag || tag.length !== 32) throw new Error('Bad hmac value')

    const useDeriveKey = typeof _crypto.subtle.deriveKey === 'function'
    const useVerify = typeof _crypto.subtle.verify === 'function'
    let sharedBaseKey: Promise<CryptoKey> | undefined
    const getBaseKey =
      typeof integrity === 'string' && integrity === encryption
        ? () => {
            if (!sharedBaseKey) sharedBaseKey = importPbkdf2BaseKey(_crypto, integrity, useDeriveKey)
            return sharedBaseKey
          }
        : undefined

    const macKey = await deriveOrImportKey(
      _crypto,
      integrity,
      { ...intOpts, salt: hmacSalt },
      [useVerify ? 'verify' : 'sign'],
      'integrity',
      getBaseKey,
    )

    const macData = utf8Encoder.encode(macBaseString)
    let valid: boolean
    if (useVerify) {
      valid = await _crypto.subtle.verify!({ name: 'HMAC' }, macKey.key, tag, macData)
    } else {
      const expected = new Uint8Array(await _crypto.subtle.sign({ name: 'HMAC' }, macKey.key, macData))
      valid = timingSafeEqual(expected, tag)
    }
    if (!valid) throw new Error('Bad hmac value')

    const encrypted = base64urlDecode(encryptedB64)
    const iv = base64urlDecode(encryptionIv)

    const encKey = await deriveOrImportKey(
      _crypto,
      encryption,
      { ...encOpts, salt: encryptionSalt, iv },
      ['decrypt'],
      'encryption',
      getBaseKey,
    )

    const decryptedBuf = await _crypto.subtle.decrypt(...getEncryptParams(encOpts.algorithm, encKey, encrypted))
    const decrypted = decodeUtf8Fatal(decryptedBuf)
    if (decrypted) return JSON.parse(decrypted) as unknown
    return null
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}
