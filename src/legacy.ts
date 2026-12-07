/**
 * Seals and unseals `Fe26.2` tickets, the format of `@hapi/iron` and of this package before version 3.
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

import { uint8ArrayToHex } from 'uint8array-extras'
import { stringifyStrict } from './codec.ts'
import { type Bytes, decodeBase64url, decodeUtf8, encodeBase64url, encodeUtf8 } from './encoding.ts'
import { IronError } from './errors.ts'

export { IronError, type IronErrorCode } from './errors.ts'

/** Algorithm used for encryption and decryption. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** Algorithm used for integrity verification. */
export type IntegrityAlgorithm = 'sha256'

/** The settings of the encryption step or of the integrity step. */
export interface SealOptionsSub<
  Algorithm extends EncryptionAlgorithm | IntegrityAlgorithm = EncryptionAlgorithm | IntegrityAlgorithm,
> {
  /** The size in bits of the random salt that a text password is stretched over. */
  readonly saltBits: number
  readonly algorithm: Algorithm
  /** The number of PBKDF2 iterations that stretch a text password. */
  readonly iterations: number
  /** The least number of characters that a text password may have. */
  readonly minPasswordlength: number
}

/** The settings of `seal` and `unseal`. {@link defaults} is one such set. */
export interface SealOptions {
  readonly encryption: SealOptionsSub<EncryptionAlgorithm>
  readonly integrity: SealOptionsSub<IntegrityAlgorithm>
  /** The lifetime of a ticket in milliseconds. With 0, a ticket never expires. */
  readonly ttl: number
  /** How long past its expiration a ticket is still accepted, in seconds. */
  readonly timestampSkewSec: number
  /** Milliseconds that are added to the clock. */
  readonly localtimeOffsetMsec: number
  /** Turns a value into the text that is sealed. By default JSON, for a value that JSON can represent exactly. */
  readonly encode?: ((data: unknown) => string) | undefined
  /** Turns the text back into a value. By default `JSON.parse`. */
  readonly decode?: ((data: string) => unknown) | undefined
}

/** Text, which is stretched into a key with PBKDF2, or bytes, which are the key itself. */
export type Password = Uint8Array | string

export declare namespace password {
  /** One password for both keys, and the id that is written into the ticket. */
  type Secret = Readonly<{ id?: string | undefined; secret: Password }>
  /** One password for each key, and the id that is written into the ticket. */
  type Specific = Readonly<{ id?: string | undefined; encryption: Password; integrity: Password }>
  /** Passwords by id. A ticket without an id uses the entry named `default`. */
  type Hash = Readonly<{ [id: string]: Password | Secret | Specific }>
}

/** The settings that `@hapi/iron` uses. Nothing applies them by itself: pass them like any other. */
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

const ALGORITHMS: Record<string, { key: { name: string; hash?: string }; keyLength: number }> = {
  'aes-128-ctr': { key: { name: 'AES-CTR' }, keyLength: 16 },
  'aes-256-cbc': { key: { name: 'AES-CBC' }, keyLength: 32 },
  'sha256': { key: { name: 'HMAC', hash: 'SHA-256' }, keyLength: 32 },
}

const IV_LENGTH = 16

type Fields = [
  prefix: string,
  id: string,
  encryptionSalt: string,
  iv: string,
  ciphertext: string,
  expiration: string,
  integritySalt: string,
  hmac: string,
]

/** Serializes, encrypts and signs a value into a ticket. */
export async function seal(object: unknown, password: password.Hash[string], options: SealOptions): Promise<string> {
  if (!options?.encryption || !options.integrity) throw new IronError('OPTIONS', 'Bad options')
  const { id = '', encryption, integrity } = normalizePassword(password)
  if (id !== '' && !/^\w+$/.test(id)) throw new IronError('OPTIONS', 'Invalid password id')

  const { ttl = 0, localtimeOffsetMsec = 0 } = options
  if (!Number.isSafeInteger(ttl) || ttl < 0) throw new IronError('OPTIONS', 'Bad options: ttl')
  const now = Date.now() + localtimeOffsetMsec
  if (!Number.isSafeInteger(now + ttl)) throw new IronError('OPTIONS', 'Bad options: localtimeOffsetMsec')
  const expiration = ttl > 0 ? String(now + ttl) : ''
  const payload = encodePayload(object, options.encode)

  const encryptionSalt = randomSalt(encryption, options.encryption)
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH))
  const encryptionKey = await deriveKey(encryption, options.encryption, encryptionSalt, 'encrypt')
  const params = cipherParams(options.encryption.algorithm, iv)
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(params, encryptionKey, payload))
  const base = `Fe26.2*${id}*${encryptionSalt}*${encodeBase64url(iv)}*${encodeBase64url(ciphertext)}*${expiration}`

  const integritySalt = randomSalt(integrity, options.integrity)
  const integrityKey = await deriveKey(integrity, options.integrity, integritySalt, 'sign')
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', integrityKey, encodeUtf8(base)))
  return `${base}*${integritySalt}*${encodeBase64url(hmac)}`
}

/** Verifies, decrypts and parses a ticket. */
export async function unseal(
  sealed: string,
  password: Password | password.Hash,
  options: SealOptions,
): Promise<unknown> {
  if (!options?.encryption || !options.integrity) throw new IronError('OPTIONS', 'Bad options')
  const now = Date.now() + (options.localtimeOffsetMsec ?? 0)

  const fields = sealed.split('*')
  if (fields.length !== 8) throw new IronError('MALFORMED', 'Incorrect number of sealed components')
  const [prefix, id, encryptionSalt, iv, ciphertext, expiration, integritySalt, hmac] = fields as Fields
  if (prefix !== 'Fe26.2') throw new IronError('MALFORMED', 'Wrong mac prefix')
  if (expiration !== '' && !/^[1-9]\d*$/.test(expiration)) throw new IronError('MALFORMED', 'Invalid expiration')

  const { encryption, integrity } = normalizePassword(findPassword(password, id))

  // The HMAC covers the first six fields as they are written. Its 32 bytes are 43 characters of base64url.
  const integrityKey = await deriveKey(integrity, options.integrity, integritySalt, 'verify')
  const base = encodeUtf8(fields.slice(0, 6).join('*'))
  const authentic = /^[\w-]{43}$/.test(hmac) &&
    await crypto.subtle.verify('HMAC', integrityKey, decodeBase64url(hmac), base)
  if (!authentic) throw new IronError('INTEGRITY', 'Bad hmac value')

  // Written so that a clock or a skew that is not a number expires the ticket.
  if (expiration !== '' && !(Number(expiration) > now - options.timestampSkewSec * 1000)) {
    throw new IronError('EXPIRED', 'Expired seal')
  }

  const encryptionKey = await deriveKey(encryption, options.encryption, encryptionSalt, 'decrypt')
  const params = cipherParams(options.encryption.algorithm, decodeBase64url(iv))
  const payload = await crypto.subtle.decrypt(params, encryptionKey, decodeBase64url(ciphertext))

  try {
    return (options.decode ?? JSON.parse)(decodeUtf8(new Uint8Array(payload)))
  } catch (cause) {
    throw new IronError('DECODE', `Failed parsing sealed object JSON: ${(cause as Error).message}`, { cause })
  }
}

/** The password for a ticket's id: the one password there is, or the entry of a set, where no id means `default`. */
function findPassword(password: Password | password.Hash, id: string): password.Hash[string] | undefined {
  if (typeof password !== 'object' || password instanceof Uint8Array || !password) return password
  const name = id || 'default'
  const entry = Object.hasOwn(password, name) ? password[name] : undefined
  if (!entry) throw new IronError('UNKNOWN_KEY', `Cannot find password: ${name}`)
  return entry
}

function normalizePassword(password: password.Hash[string] | undefined): password.Specific {
  const { id, encryption, integrity } = typeof password !== 'object' || password instanceof Uint8Array || !password
    ? { id: undefined, encryption: password, integrity: password }
    : 'secret' in password
    ? { id: password.id, encryption: password.secret, integrity: password.secret }
    : password
  if (!encryption?.length || !integrity?.length) throw new IronError('OPTIONS', 'Empty password')
  return { id, encryption, integrity }
}

/** A text password is stretched over a fresh random salt. A key buffer is the key itself and has none. */
function randomSalt(password: Password, step: SealOptionsSub): string {
  if (typeof password !== 'string') return ''
  if (!(step.saltBits > 0)) throw new IronError('OPTIONS', 'Missing salt and saltBits options')
  return uint8ArrayToHex(crypto.getRandomValues(new Uint8Array(Math.ceil(step.saltBits / 8))))
}

async function deriveKey(password: Password, step: SealOptionsSub, salt: string, usage: KeyUsage): Promise<CryptoKey> {
  const algorithm = Object.hasOwn(ALGORITHMS, step.algorithm) ? ALGORITHMS[step.algorithm] : undefined
  if (!algorithm) throw new IronError('OPTIONS', `Unknown algorithm: ${step.algorithm}`)
  const { key, keyLength } = algorithm

  if (typeof password !== 'string') {
    if (password.length < keyLength) throw new IronError('OPTIONS', 'Key buffer (password) too small')
    // WebCrypto takes the size of an AES key from the key itself, so a longer buffer would run a larger AES.
    if (key.name !== 'HMAC' && password.length > keyLength) {
      throw new IronError('OPTIONS', 'Key buffer (password) too large')
    }
    return await crypto.subtle.importKey('raw', new Uint8Array(password), key, false, [usage])
  }

  // Written so that a minimum that is not a number refuses every password.
  if (!(password.length >= step.minPasswordlength)) {
    const message = `Password string too short (min ${step.minPasswordlength} characters required)`
    throw new IronError('OPTIONS', message)
  }
  const base = await crypto.subtle.importKey('raw', encodeUtf8(password), 'PBKDF2', false, ['deriveKey'])
  const params = { name: 'PBKDF2', hash: 'SHA-1', salt: encodeUtf8(salt), iterations: step.iterations }
  return await crypto.subtle.deriveKey(params, base, { ...key, length: keyLength * 8 }, false, [usage])
}

function cipherParams(algorithm: EncryptionAlgorithm, iv: Bytes): AesCtrParams | AesCbcParams {
  // The whole 16-byte block is the counter.
  return algorithm === 'aes-128-ctr' ? { name: 'AES-CTR', counter: iv, length: 128 } : { name: 'AES-CBC', iv }
}

function encodePayload(object: unknown, encode: SealOptions['encode'] = stringifyStrict): Bytes {
  try {
    const text = encode(object)
    if (typeof text !== 'string') throw new TypeError('encode did not return a string')
    return encodeUtf8(text)
  } catch (cause) {
    throw new IronError('ENCODE', 'Data is not JSON serializable', { cause })
  }
}
