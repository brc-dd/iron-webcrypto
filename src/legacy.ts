/**
 * Seals and unseals legacy `Fe26.2` tickets, compatible with `@hapi/iron` and `iron-webcrypto` v1/v2.
 *
 * @example
 * ```ts
 * import { defaults, seal, unseal } from 'iron-webcrypto/legacy'
 *
 * const password = 'a password of at least 32 characters'
 * const ticket = await seal({ user: 42 }, password, defaults)
 * const value = await unseal(ticket, password, defaults) // { user: 42 }
 * ```
 *
 * @module
 */

import { cipherParams } from './algorithms.ts'
import { parseJson, stringifyStrict } from './codec.ts'
import {
  type Bytes,
  decodeBase64url,
  decodeCanonicalBase64url,
  decodeUtf8,
  encodeBase64url,
  encodeHex,
  encodeUtf8,
} from './encoding.ts'
import { assertWebCrypto, IronError } from './errors.ts'
import { argError, copyBytes, formatValue, isObject, requireInt } from './validate.ts'

export { IronError, type IronErrorCode } from './errors.ts'

/** Cipher algorithm supported by `Fe26.2`. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** MAC hash algorithm supported by `Fe26.2`. */
export type IntegrityAlgorithm = 'sha256'

/** Settings for either the encryption or integrity step. */
export interface SealOptionsSub<
  Algorithm extends EncryptionAlgorithm | IntegrityAlgorithm = EncryptionAlgorithm | IntegrityAlgorithm,
> {
  /** Random salt size in bits for PBKDF2 password stretching. */
  readonly saltBits: number
  readonly algorithm: Algorithm
  /** PBKDF2 iteration count for text passwords. */
  readonly iterations: number
  /** Minimum character length required for text passwords. */
  readonly minPasswordlength: number
}

/** Configuration passed to {@link seal} and {@link unseal}. */
export interface SealOptions {
  readonly encryption: SealOptionsSub<EncryptionAlgorithm>
  readonly integrity: SealOptionsSub<IntegrityAlgorithm>
  /** Ticket lifetime in milliseconds (`0` disables expiration). */
  readonly ttl: number
  /** Grace window past expiration in seconds. */
  readonly timestampSkewSec: number
  /**
   * Offset added to `Date.now()` in milliseconds.
   * @default 0
   */
  readonly localtimeOffsetMsec?: number | undefined
  /** Custom payload serializer. Defaults to strict JSON serialization. */
  readonly encode?: ((data: unknown) => string) | undefined
  /** Custom payload deserializer. Defaults to `JSON.parse`. */
  readonly decode?: ((data: string) => unknown) | undefined
}

/** Text password (stretched via PBKDF2-SHA1) or raw key bytes. */
export type Password = Uint8Array | string

export declare namespace password {
  /** Single password shared by encryption and integrity, with optional ticket `id`. */
  type Secret = Readonly<{ id?: string | undefined; secret: Password }>
  /** Separate encryption and integrity passwords, with optional ticket `id`. */
  type Specific = Readonly<{ id?: string | undefined; encryption: Password; integrity: Password }>
  /** Map of password entries keyed by ticket `id` (`default` matches tickets without an `id`). */
  type Hash = Readonly<{ [id: string]: Password | Secret | Specific }>
}

/** Default `@hapi/iron` settings, frozen at both top and nested levels. */
export const defaults: SealOptions & { readonly localtimeOffsetMsec: number } = /* @__PURE__ */ Object.freeze({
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

interface LegacyAlgSpec {
  readonly key: { name: string; hash?: string }
  readonly keyLength: number
}

interface ParsedStep extends LegacyAlgSpec {
  readonly password: string | Bytes
  readonly saltBits: number
  readonly iterations: number
}

type LegacyFields = [
  prefix: string,
  id: string,
  encryptionSalt: string,
  iv: string,
  ciphertext: string,
  expiration: string,
  integritySalt: string,
  hmac: string,
]

const CIPHERS: Record<EncryptionAlgorithm, LegacyAlgSpec> = {
  'aes-128-ctr': { key: { name: 'AES-CTR' }, keyLength: 16 },
  'aes-256-cbc': { key: { name: 'AES-CBC' }, keyLength: 32 },
}

const MACS: Record<IntegrityAlgorithm, LegacyAlgSpec> = {
  'sha256': { key: { name: 'HMAC', hash: 'SHA-256' }, keyLength: 32 },
}

const IV_BYTES = 16
const HMAC_BYTES = 32
// WebCrypto getRandomValues is capped at 65,536 bytes (524,288 bits) per call.
const MAX_SALT_BITS = 524_288
const MAX_ITERATIONS = 2 ** 32 - 1

const parseJsonText = (text: string): unknown => parseJson(() => text)

/** Serializes, encrypts, and signs `value` into an `Fe26.2` ticket. */
export async function seal(value: unknown, password: password.Hash[string], options: SealOptions): Promise<string> {
  assertWebCrypto()
  const steps = parseSteps(options)
  const { id = '', encryption, integrity } = parsePasswords(password)
  if (typeof id !== 'string' || !/^\w*$/.test(id)) throw argError(typeof id === 'string', 'Invalid password id')

  const { ttl = 0, localtimeOffsetMsec, encode = stringifyStrict } = options
  requireInt(ttl, 0, Number.MAX_SAFE_INTEGER, 'Bad options: ttl')
  const now = parseClock(localtimeOffsetMsec)
  if (!Number.isSafeInteger(now + ttl)) throw new RangeError('Bad options: ttl')
  const expiration = ttl > 0 ? String(now + ttl) : ''
  if (typeof encode !== 'function') throw new TypeError('Bad options: encode')

  const cipher = parseStep(steps.encryption, encryption, CIPHERS, true)
  const mac = parseStep(steps.integrity, integrity, MACS, true)
  const payload = encodePayload(() => encode(value))

  try {
    const encSalt = generateSalt(cipher)
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))
    const encKey = await deriveLegacyKey(cipher, encSalt, 'encrypt')
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(cipherParams(cipher.key.name, iv), encKey, payload))
    const base = `Fe26.2*${id}*${encSalt}*${encodeBase64url(iv)}*${encodeBase64url(ciphertext)}*${expiration}`

    const macSalt = generateSalt(mac)
    const macKey = await deriveLegacyKey(mac, macSalt, 'sign')
    const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, encodeUtf8(base)))
    return `${base}*${macSalt}*${encodeBase64url(hmac)}`
  } catch (cause) {
    throw new IronError('UNSUPPORTED', 'This runtime could not seal the ticket', { cause })
  }
}

/** Verifies, decrypts, and decodes an `Fe26.2` ticket. */
export async function unseal(
  ticket: string,
  password: Password | password.Hash,
  options: SealOptions,
): Promise<unknown> {
  assertWebCrypto()
  const steps = parseSteps(options)
  const { timestampSkewSec, localtimeOffsetMsec, decode = parseJsonText } = options
  if (typeof timestampSkewSec !== 'number' || !Number.isFinite(timestampSkewSec)) {
    throw argError(typeof timestampSkewSec === 'number', 'Bad options: timestampSkewSec')
  }
  const now = parseClock(localtimeOffsetMsec)
  if (typeof decode !== 'function') throw new TypeError('Bad options: decode')

  const fields = typeof ticket === 'string' ? ticket.split('*') : []
  if (fields.length !== 8) throw new IronError('MALFORMED', 'Incorrect number of sealed components')
  const [prefix, id, encSalt, iv, ciphertext, expiration, macSalt, hmac] = fields as LegacyFields
  if (prefix !== 'Fe26.2') throw new IronError('MALFORMED', 'Wrong mac prefix')
  if (expiration !== '' && !/^[1-9]\d*$/.test(expiration)) throw new IronError('MALFORMED', 'Invalid expiration')

  const { encryption, integrity } = parsePasswords(lookupPassword(password, id))
  const mac = parseStep(steps.integrity, integrity, MACS, false)
  const cipher = parseStep(steps.encryption, encryption, CIPHERS, false)

  // Require canonical 32-byte base64url HMAC and empty salt for raw keys so tickets have one canonical spelling.
  const tag = decodeCanonicalBase64url(hmac)
  let valid = false
  try {
    valid = tag?.length === HMAC_BYTES && (typeof mac.password === 'string' || macSalt === '') &&
      await crypto.subtle.verify(
        'HMAC',
        await deriveLegacyKey(mac, macSalt, 'verify'),
        tag,
        encodeUtf8(fields.slice(0, 6).join('*')),
      )
  } catch {
    // Treat runtime verification failures identically to invalid HMACs.
  }
  if (!valid) throw new IronError('INTEGRITY', 'Bad hmac value')

  if (expiration !== '' && Number(expiration) <= now - timestampSkewSec * 1000) {
    throw new IronError('EXPIRED', 'Expired seal')
  }

  let payload: ArrayBuffer
  try {
    const encKey = await deriveLegacyKey(cipher, encSalt, 'decrypt')
    payload = await crypto.subtle.decrypt(
      cipherParams(cipher.key.name, decodeBase64url(iv)),
      encKey,
      decodeBase64url(ciphertext),
    )
  } catch {
    throw new IronError('INTEGRITY', 'Bad encrypted value')
  }

  try {
    return await decode(decodeUtf8(new Uint8Array(payload)))
  } catch (cause) {
    throw new IronError('DECODE', 'Failed parsing sealed object JSON', { cause })
  }
}

function parseSteps(options: SealOptions): Pick<SealOptions, 'encryption' | 'integrity'> {
  if (!isObject(options)) throw new TypeError('Bad options')
  const { encryption, integrity } = options
  if (!isObject(encryption) || !isObject(integrity)) throw new TypeError('Bad options')
  return { encryption, integrity }
}

function parseClock(offset = 0): number {
  const now = typeof offset === 'number' ? Math.floor(Date.now() + offset) : NaN
  if (now >= 0 && now < 2 ** 53) return now
  throw argError(typeof offset === 'number', 'Bad options: localtimeOffsetMsec')
}

function lookupPassword(password: Password | password.Hash, id: string): password.Hash[string] | undefined {
  if (!isObject(password)) return password
  const name = id || 'default'
  const entry = Object.hasOwn(password, name) ? (password as password.Hash)[name] : undefined
  if (!entry) throw new IronError('UNRECOGNIZED', `Cannot find password: ${name}`)
  return entry
}

function parsePasswords(password: unknown): { id: unknown; encryption: string | Bytes; integrity: string | Bytes } {
  if (!isObject(password)) {
    const single = parsePasswordValue(password)
    return { id: undefined, encryption: single, integrity: single }
  }
  if ('secret' in password) {
    const { id, secret } = password as password.Secret
    const single = parsePasswordValue(secret)
    return { id, encryption: single, integrity: single }
  }
  const { id, encryption, integrity } = password as password.Specific
  return { id, encryption: parsePasswordValue(encryption), integrity: parsePasswordValue(integrity) }
}

function parsePasswordValue(password: unknown): string | Bytes {
  const value = typeof password === 'string' ? password : copyBytes(password)
  if (!value?.length) throw argError(value !== undefined, 'Empty password')
  return value
}

function parseStep(
  step: SealOptionsSub,
  password: string | Bytes,
  algorithms: Record<string, LegacyAlgSpec>,
  sealing: boolean,
): ParsedStep {
  const { algorithm: name } = step
  const spec = typeof name === 'string' && Object.hasOwn(algorithms, name) ? algorithms[name] : undefined
  if (!spec) {
    throw argError(
      typeof name === 'string',
      `Unknown algorithm: ${typeof name === 'string' ? name : formatValue(name)}`,
    )
  }

  if (typeof password !== 'string') {
    if (password.length < spec.keyLength) throw new RangeError('Key buffer (password) too small')
    // WebCrypto infers AES key size from the buffer length, so reject oversized AES keys.
    if (spec.key.name !== 'HMAC' && password.length > spec.keyLength) {
      throw new RangeError('Key buffer (password) too large')
    }
    return { ...spec, password, saltBits: 0, iterations: 0 }
  }

  const { minPasswordlength, iterations } = step
  const minLen = requireInt(minPasswordlength, 0, Number.MAX_SAFE_INTEGER, 'Bad options: minPasswordlength')
  if (password.length < minLen) throw new RangeError(`Password string too short (min ${minLen} characters required)`)

  let saltBits = 0
  if (sealing) {
    const { saltBits: rawSaltBits } = step
    if (!rawSaltBits) throw argError(typeof rawSaltBits === 'number', 'Missing salt and saltBits options')
    saltBits = requireInt(rawSaltBits, 1, MAX_SALT_BITS, 'Bad options: saltBits')
  }

  return {
    ...spec,
    password,
    saltBits,
    iterations: requireInt(iterations, 1, MAX_ITERATIONS, 'Bad options: iterations'),
  }
}

function generateSalt({ password, saltBits }: ParsedStep): string {
  if (typeof password !== 'string') return ''
  return encodeHex(crypto.getRandomValues(new Uint8Array(Math.ceil(saltBits / 8))))
}

async function deriveLegacyKey(step: ParsedStep, salt: string, usage: KeyUsage): Promise<CryptoKey> {
  const { key, keyLength, password, iterations } = step
  if (typeof password !== 'string') return await crypto.subtle.importKey('raw', password, key, false, [usage])
  const base = await crypto.subtle.importKey('raw', encodeUtf8(password), 'PBKDF2', false, ['deriveKey'])
  return await crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-1', salt: encodeUtf8(salt), iterations },
    base,
    { ...key, length: keyLength * 8 },
    false,
    [usage],
  )
}

function encodePayload(encode: () => string): Bytes {
  try {
    const text = encode()
    if (typeof text === 'string') return encodeUtf8(text)
  } catch (cause) {
    throw new IronError('ENCODE', 'Data is not JSON serializable', { cause })
  }
  throw new IronError('ENCODE', 'Data is not JSON serializable')
}
