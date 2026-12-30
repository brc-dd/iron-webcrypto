import { type Bytes, encodeHex, encodeUtf8 } from './encoding.ts'
import type { _Algorithm, Algorithms, EncryptionAlgorithm, GenerateKeyOptions, Key, SealOptionsSub } from './types.ts'
import { copyBytes, isObject, isUint8Array, MAX_UINT32 } from './validate.ts'

export type SecretMaterial = string | Bytes

export interface ResolvedAlgorithm {
  readonly keyBits: number
  readonly ivBits: number | undefined
  readonly name: string
  readonly isHmac: boolean
}

export interface NormalizedPassword {
  readonly id: string
  readonly encryption: SecretMaterial
  readonly integrity: SecretMaterial
}

/** Configuration of each supported algorithm. */
export const algorithms: Algorithms = /* @__PURE__ */ Object.freeze({
  'aes-128-ctr': /* @__PURE__ */ Object.freeze({ keyBits: 128, ivBits: 128, name: 'AES-CTR' }),
  'aes-256-cbc': /* @__PURE__ */ Object.freeze({ keyBits: 256, ivBits: 128, name: 'AES-CBC' }),
  'sha256': /* @__PURE__ */ Object.freeze({ keyBits: 256, ivBits: undefined, name: 'SHA-256' }),
})

export const HMAC_BYTES = 32
export const PASSWORD_ID_RE: RegExp = /^\w+$/

export function randomBytes(bits: number): Bytes {
  if (!Number.isFinite(bits) || bits < 1) throw new Error('Invalid random bits count')
  return crypto.getRandomValues(new Uint8Array(Math.ceil(bits / 8)))
}

export function resolveAlgorithm(name: unknown, expected?: 'encryption' | 'integrity'): ResolvedAlgorithm {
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

export function cipherParams(algorithm: EncryptionAlgorithm, iv: Bytes): AesCbcParams | AesCtrParams {
  return algorithm === 'aes-128-ctr' ? { name: 'AES-CTR', counter: iv, length: 128 } : { name: 'AES-CBC', iv }
}

/** Snapshots public step options and clears `salt`/`iv` as own properties so inherited values are never read. */
export function pickStepOptions<Algorithm extends _Algorithm>(
  step: SealOptionsSub<Algorithm>,
): GenerateKeyOptions<Algorithm> {
  return {
    algorithm: step.algorithm,
    saltBits: step.saltBits,
    iterations: step.iterations,
    minPasswordlength: step.minPasswordlength,
    salt: undefined,
    iv: undefined,
  }
}

export function snapshotSecret(password: unknown): SecretMaterial {
  if (typeof password === 'string') {
    if (password.length === 0) throw new Error('Empty password')
    return password
  }
  const copied = copyBytes(password)
  if (!copied || copied.length === 0) throw new Error('Empty password')
  return copied
}

export function zeroSecret(secret: SecretMaterial): void {
  if (typeof secret !== 'string') secret.fill(0)
}

export function lookupPassword(password: unknown, id: string): unknown {
  if (!isObject(password)) return password
  const key = id || 'default'
  const entry = Object.hasOwn(password, key) ? password[key] : undefined
  if (!entry) {
    if (!PASSWORD_ID_RE.test(key)) throw new Error('Cannot find password: [invalid]')
    const label = key.length > 64 ? `${key.slice(0, 64)}...` : key
    throw new Error(`Cannot find password: ${label}`)
  }
  return entry
}

export function normalizePassword(raw: unknown, readId: boolean): NormalizedPassword {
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

/** Shares one PBKDF2 base-key import when both steps use the same string password. */
export function sharedPbkdf2BaseKey(a: SecretMaterial, b: SecretMaterial): (() => Promise<CryptoKey>) | undefined {
  if (typeof a !== 'string' || a !== b) return undefined
  let shared: Promise<CryptoKey> | undefined
  return () => (shared ??= importPbkdf2BaseKey(a))
}

export async function deriveOrImportKey(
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

// Do not zero the encoded password after importKey: some WebCrypto implementations (e.g. webcrypto-core 1.7.x in
// Next.js 12.2-13.4.4 edge runtimes) retain a view of the imported buffer rather than copying it.
function importPbkdf2BaseKey(password: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', encodeUtf8(password), 'PBKDF2', false, ['deriveKey'])
}
