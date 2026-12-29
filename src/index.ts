import type { _Crypto, Aes, Cipher, Hmac, Usage } from './_crypto.ts'
import {
  type Bytes,
  copyBytes,
  decodeCanonicalBase64url,
  decodeUtf8Fatal,
  encodeHex,
  encodeUtf8,
  hasOwn,
  isObject,
  isUint8Array,
  isWellFormedString,
  timingSafeEqual,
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
  SealOptionsSub,
} from './types.ts'
import { base64urlDecode, base64urlEncode, bufferToString } from './utils.ts'

export type * from './types.ts'
export * from './utils.ts'

type SealedParts = [
  prefix: string,
  rawPasswordId: string,
  encryptionSalt: string,
  encryptionIv: string,
  encryptedB64: string,
  expiration: string,
  hmacSalt: string,
  hmac: string,
]

const MAX_UINT32 = 0xffff_ffff

/** The default encryption and integrity settings. */
export const defaults: SealOptions = {
  encryption: { saltBits: 256, algorithm: 'aes-256-cbc', iterations: 1, minPasswordlength: 32 },
  integrity: { saltBits: 256, algorithm: 'sha256', iterations: 1, minPasswordlength: 32 },
  ttl: 0,
  timestampSkewSec: 60,
  localtimeOffsetMsec: 0,
}

/** Clones the options object. */
export const clone = (options: SealOptions): SealOptions => ({
  ...options,
  encryption: { ...options.encryption },
  integrity: { ...options.integrity },
})

/** Configuration of each supported algorithm. */
export const algorithms: {
  readonly 'aes-128-ctr': { readonly keyBits: 128; readonly ivBits: 128; readonly name: 'AES-CTR' }
  readonly 'aes-256-cbc': { readonly keyBits: 256; readonly ivBits: 128; readonly name: 'AES-CBC' }
  readonly 'sha256': { readonly keyBits: 256; readonly name: 'SHA-256' }
} = /* @__PURE__ */ Object.freeze({
  'aes-128-ctr': /* @__PURE__ */ Object.freeze({ keyBits: 128, ivBits: 128, name: 'AES-CTR' }),
  'aes-256-cbc': /* @__PURE__ */ Object.freeze({ keyBits: 256, ivBits: 128, name: 'AES-CBC' }),
  'sha256': /* @__PURE__ */ Object.freeze({ keyBits: 256, name: 'SHA-256' }),
})

/** MAC normalization format version. */
export const macFormatVersion = '2'

/** MAC normalization prefix. */
export const macPrefix = 'Fe26.2'

/**
 * Generates cryptographically strong pseudorandom bits.
 * @param _crypto WebCrypto implementation
 * @param bits Number of bits to generate (finite number >= 1, rounded up to whole bytes)
 * @returns Random bytes as a `Uint8Array`
 */
export const randomBits = (_crypto: _Crypto, bits: number): Uint8Array => {
  if (!Number.isFinite(bits) || bits < 1) {
    throw new Error('Invalid random bits count')
  }
  const bytes = new Uint8Array(Math.ceil(bits / 8))
  _crypto.getRandomValues(bytes)
  return bytes
}

interface ResolvedAlgorithm {
  readonly keyBits: number
  readonly ivBits: number | undefined
  readonly keyParams: Aes | Hmac
  readonly isHmac: boolean
}

function resolveAlgorithm(name: unknown, expected?: 'encryption' | 'integrity'): ResolvedAlgorithm {
  if (typeof name !== 'string' || !hasOwn(algorithms, name)) {
    throw new Error(`Unknown algorithm: ${String(name)}`)
  }
  const alg = name as _Algorithm
  const isHmac = alg === 'sha256'
  if ((expected === 'encryption' && isHmac) || (expected === 'integrity' && !isHmac)) {
    throw new Error(`Unknown algorithm: ${alg}`)
  }
  if (alg === 'sha256') {
    const spec = algorithms.sha256
    return {
      keyBits: spec.keyBits,
      ivBits: undefined,
      keyParams: { name: 'HMAC', hash: spec.name, length: spec.keyBits },
      isHmac: true,
    }
  }
  const spec = algorithms[alg]
  const keyParams: Aes =
    spec.name === 'AES-CTR' ? { name: 'AES-CTR', length: spec.keyBits } : { name: 'AES-CBC', length: spec.keyBits }
  return { keyBits: spec.keyBits, ivBits: spec.ivBits, keyParams, isHmac: false }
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
function importPbkdf2BaseKey(_crypto: _Crypto, password: string): Promise<object> {
  return _crypto.subtle.importKey('raw', encodeUtf8(password), { name: 'PBKDF2' }, false, ['deriveKey'])
}

function sharedPbkdf2BaseKey(
  _crypto: _Crypto,
  a: SecretMaterial,
  b: SecretMaterial,
): (() => Promise<object>) | undefined {
  if (typeof a !== 'string' || a !== b) return undefined
  let shared: Promise<object> | undefined
  return () => {
    if (!shared) shared = importPbkdf2BaseKey(_crypto, a)
    return shared
  }
}

interface InternalKey {
  readonly key: CryptoKey
  readonly salt: string
  readonly iv: Bytes
}

async function deriveOrImportKey(
  _crypto: _Crypto,
  secret: SecretMaterial,
  options: GenerateKeyOptions,
  alg: ResolvedAlgorithm,
  usages: Usage[],
  getBaseKey?: () => Promise<object>,
  requireParams = false,
): Promise<InternalKey> {
  let iv: Bytes | undefined
  const { iv: optIv } = options
  if (optIv != null) {
    const copiedIv = copyBytes(optIv)
    if (!copiedIv) throw new Error('Bad options: iv')
    iv = copiedIv
  } else if (alg.ivBits !== undefined) {
    if (requireParams) throw new Error('Missing iv')
    iv = randomBits(_crypto, alg.ivBits) as Bytes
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
      salt = encodeHex(randomBits(_crypto, saltBits))
    }

    const baseKey = await (getBaseKey ? getBaseKey() : importPbkdf2BaseKey(_crypto, secret))
    const pbkdf2Params = { name: 'PBKDF2' as const, hash: 'SHA-1' as const, salt: encodeUtf8(salt), iterations }
    const derivedKey = await _crypto.subtle.deriveKey(pbkdf2Params, baseKey, alg.keyParams, false, usages)

    return { key: derivedKey, salt, iv } as InternalKey
  }

  if (secret.length < alg.keyBits / 8) throw new Error('Key buffer (password) too small')
  // Omit `length` for raw HMAC imports so keys longer than 32 bytes use all their bytes instead of throwing.
  const importParams: Aes | Hmac = alg.isHmac ? { name: 'HMAC', hash: 'SHA-256' } : alg.keyParams
  const key = await _crypto.subtle.importKey('raw', secret, importParams, false, usages)
  return { key, salt: '', iv } as InternalKey
}

/**
 * Generates a key from a password string or raw `Uint8Array`.
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Algorithm and PBKDF2 key-derivation options
 * @returns Object containing `key`, `salt`, and `iv` (`iv` is `undefined` for `'sha256'` unless provided in `options`)
 */
export const generateKey = async (_crypto: _Crypto, password: Password, options: GenerateKeyOptions): Promise<Key> => {
  // Do not zero `secret`: the returned CryptoKey may retain a view of it on runtimes like webcrypto-core 1.7.x.
  const secret = snapshotSecret(password)
  if (!isObject(options)) throw new Error('Bad options')
  const alg = resolveAlgorithm(options.algorithm)
  const usages: Usage[] = alg.isHmac ? ['sign', 'verify'] : ['encrypt', 'decrypt']
  return deriveOrImportKey(_crypto, secret, options, alg, usages)
}

function cipherParams(algorithm: EncryptionAlgorithm, iv: Bytes): Cipher {
  return algorithm === 'aes-128-ctr' ? { name: 'AES-CTR', counter: iv, length: 128 } : { name: 'AES-CBC', iv }
}

function toDataBytes(data: Uint8Array | string): Bytes {
  if (typeof data === 'string') {
    if (!isWellFormedString(data)) throw new TypeError('Data must be a well-formed string')
    return encodeUtf8(data)
  }
  const bytes = copyBytes(data)
  if (!bytes) throw new TypeError('Data must be a string or Uint8Array')
  return bytes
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
export const encrypt = async (
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: string,
): Promise<{ encrypted: Uint8Array; key: Key }> => {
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
export const decrypt = async (
  _crypto: _Crypto,
  password: Password,
  options: GenerateKeyOptions<EncryptionAlgorithm>,
  data: Uint8Array | string,
): Promise<string> => {
  const secret = snapshotSecret(password)
  try {
    if (!isObject(options)) throw new Error('Bad options')
    const { algorithm } = options
    const alg = resolveAlgorithm(algorithm, 'encryption')
    const dataBytes = toDataBytes(data)
    const key = await deriveOrImportKey(_crypto, secret, options, alg, ['encrypt', 'decrypt'], undefined, true)
    const decrypted = await _crypto.subtle.decrypt(cipherParams(algorithm, key.iv), key.key, dataBytes)
    return bufferToString(new Uint8Array(decrypted))
  } finally {
    zeroSecret(secret)
  }
}

/**
 * Calculates an HMAC digest.
 * @param _crypto WebCrypto implementation
 * @param password Password string or raw key `Uint8Array`
 * @param options Integrity algorithm and key-derivation options
 * @param data Well-formed UTF-16 string to calculate the HMAC over
 * @returns Object containing the base64url `digest` and `salt`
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
    if (typeof data !== 'string' || !isWellFormedString(data)) throw new TypeError('Data must be a well-formed string')
    const alg = resolveAlgorithm(options.algorithm, 'integrity')
    const key = await deriveOrImportKey(_crypto, secret, options, alg, ['sign', 'verify'])
    const signed = await _crypto.subtle.sign({ name: 'HMAC' }, key.key, encodeUtf8(data))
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

/**
 * Serializes, encrypts, and signs a value into an `Fe26.2` ticket string.
 * @param _crypto WebCrypto implementation
 * @param object Value to seal
 * @param password Password string, raw `Uint8Array`, or `{ id?, secret }` / `{ id?, encryption, integrity }` object
 * @param options Sealing options (algorithms, PBKDF2 settings, `ttl`, and clock offset)
 * @returns Sealed `Fe26.2` ticket string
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
  const ttl = options.ttl ?? 0
  if (!Number.isFinite(ttl) || Math.abs(ttl) >= 1e21) throw new Error('Bad options: ttl')

  // Serialize before password normalization so cyclic or ill-formed objects fail fast.
  const objectString = JSON.stringify(object)
  const plaintext = typeof objectString === 'string' ? toDataBytes(objectString) : undefined

  const { id, encryption, integrity } = normalizePassword(password, true)
  try {
    if (id && !/^\w+$/.test(id)) throw new Error('Invalid password id')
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

    const encryptedB64 = base64urlEncode(encrypted)
    const iv = base64urlEncode(encKey.iv)
    const expiration = ttl ? Math.floor(now + ttl) : ''
    const macBaseString = `${macPrefix}*${id}*${encKey.salt}*${iv}*${encryptedB64}*${expiration}`

    const signed = await _crypto.subtle.sign({ name: 'HMAC' }, intKey.key, encodeUtf8(macBaseString))
    return `${macBaseString}*${intKey.salt}*${base64urlEncode(new Uint8Array(signed))}`
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

/**
 * Verifies, decrypts, and reconstructs an `Fe26.2` ticket string into its original value.
 * @param _crypto WebCrypto implementation
 * @param sealed Sealed ticket string generated by `seal()`
 * @param password Password string, raw `Uint8Array`, or `{ [id]: password }` map (`default` handles tickets without an ID)
 * @param options Unsealing options (algorithms, PBKDF2 settings, `timestampSkewSec`, and clock offset)
 * @returns Verified decrypted value (or `null` for an empty plaintext)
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
  const timestampSkewSec = options.timestampSkewSec ?? 60
  if (!Number.isFinite(timestampSkewSec)) {
    throw new Error('Bad options: timestampSkewSec')
  }

  const parts = typeof sealed === 'string' ? sealed.split('*', 9) : []
  if (parts.length !== 8) throw new Error('Incorrect number of sealed components')

  const [prefix, rawPasswordId, encryptionSalt, encryptionIv, encryptedB64, expiration, hmacSalt, hmac] =
    parts as SealedParts

  if (macPrefix !== prefix) throw new Error('Wrong mac prefix')

  if (expiration) {
    if (!/^\d+$/.test(expiration)) throw new Error('Invalid expiration')
    const exp = Number.parseInt(expiration, 10)
    if (exp <= now - timestampSkewSec * 1000) throw new Error('Expired seal')
  }

  const passwordId = rawPasswordId || 'default'
  let rawPass: unknown

  if (typeof password === 'string' || isUint8Array(password)) {
    rawPass = password
  } else if (isObject(password)) {
    const entry = hasOwn(password, passwordId) ? password[passwordId] : undefined
    if (!entry) {
      if (!/^\w+$/.test(passwordId)) throw new Error('Cannot find password: [invalid]')
      const label = passwordId.length > 64 ? `${passwordId.slice(0, 64)}...` : passwordId
      throw new Error(`Cannot find password: ${label}`)
    }
    rawPass = entry
  } else {
    throw new Error('Empty password')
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

    const tag = decodeCanonicalBase64url(hmac)
    if (!tag || tag.length !== 32) throw new Error('Bad hmac value')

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

    const macBaseString = sealed.slice(0, sealed.length - hmacSalt.length - hmac.length - 2)
    const expected = new Uint8Array(await _crypto.subtle.sign({ name: 'HMAC' }, macKey.key, encodeUtf8(macBaseString)))
    if (!timingSafeEqual(expected, tag)) throw new Error('Bad hmac value')

    const encrypted = base64urlDecode(encryptedB64) as Bytes
    const iv = base64urlDecode(encryptionIv)

    const encKey = await deriveOrImportKey(
      _crypto,
      encryption,
      { ...encOpts, salt: encryptionSalt, iv },
      encAlg,
      ['decrypt'],
      getBaseKey,
    )

    const decryptedBuf = await _crypto.subtle.decrypt(cipherParams(encOpts.algorithm, encKey.iv), encKey.key, encrypted)
    const decrypted = decodeUtf8Fatal(decryptedBuf)
    if (decrypted) return JSON.parse(decrypted) as unknown
    return null
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}
