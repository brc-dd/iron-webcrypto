/**
 * Legacy `Fe26.2` ticket sealing and unsealing compatible with `@hapi/iron` and `iron-webcrypto` v1/v2.
 *
 * Intended for reading and migrating existing `Fe26.2` tickets. For new tickets, prefer `createSealer` from
 * `iron-webcrypto`. Error messages stay aligned with `@hapi/iron` 7.0.1 for consumers matching on message strings,
 * with these deliberate exceptions:
 *
 * - Missing `default` entry for an ID-less ticket reports `Cannot find password: default` (not `Cannot find password: `),
 *   and missing IDs containing non-`\w` characters or exceeding 64 characters are sanitized (`[invalid]` or truncated).
 * - `Failed parsing sealed object JSON` omits the parser suffix (avoiding payload leaks); `cause` holds a generic
 *   `SyntaxError`, a `TypeError` on invalid UTF-8, or the error thrown by a custom `decode`.
 * - Any `encode` failure (or non-string return) reports `Data is not JSON serializable`; invalid UTF-8 payloads report
 *   `DECODE`; leading-zero expirations report `Invalid expiration`; non-string tickets report
 *   `Incorrect number of sealed components`.
 * - Decryption failures under a valid HMAC report `Bad encrypted value`, unsupported crypto in `seal`/`unseal` reports
 *   `UNSUPPORTED`, and invalid arguments throw `RangeError`/`TypeError` (e.g. `Key buffer (password) too large`,
 *   `Bad options: <field>`).
 *
 * @example
 * ```ts
 * import { defaults, seal, unseal } from 'iron-webcrypto/legacy'
 *
 * const password = 'a-high-entropy-secret-of-at-least-32-chars'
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
import { argError, assertInt, copyBytes, formatValue, isObject, MAX_UINT32 } from './validate.ts'

export { IronError, type IronErrorCode } from './errors.ts'

/** Encryption ciphers supported by `Fe26.2`. */
export type EncryptionAlgorithm = 'aes-128-ctr' | 'aes-256-cbc'

/** Integrity HMAC hash supported by `Fe26.2`. */
export type IntegrityAlgorithm = 'sha256'

/** Configuration for either the encryption or integrity step. PBKDF2 fields are ignored for raw key buffers. */
export interface SealOptionsSub<
  Algorithm extends EncryptionAlgorithm | IntegrityAlgorithm = EncryptionAlgorithm | IntegrityAlgorithm,
> {
  /** Random salt size in bits (`1` to `524_288`, rounded up to whole bytes). Used by `seal` only. */
  readonly saltBits: number
  /** Cipher (`'aes-256-cbc'` or `'aes-128-ctr'`) or integrity hash (`'sha256'`). */
  readonly algorithm: Algorithm
  /** PBKDF2-HMAC-SHA1 iteration count (`1` to `2^32 - 1`). Runs on every `seal` and `unseal`. */
  readonly iterations: number
  /** Minimum accepted length (in UTF-16 code units) for string passwords. */
  readonly minPasswordlength: number
}

/** Options for {@link seal} and {@link unseal}. Spread {@link defaults} to override individual fields. */
export interface SealOptions {
  /** Cipher configuration. */
  readonly encryption: SealOptionsSub<EncryptionAlgorithm>
  /** HMAC integrity configuration. */
  readonly integrity: SealOptionsSub<IntegrityAlgorithm>
  /**
   * Ticket lifetime in milliseconds (non-negative finite number; expiration is floored to whole milliseconds; `0`
   * disables expiration). Used by `seal` only.
   */
  readonly ttl: number
  /** Clock skew tolerance in seconds (any finite number). Used by `unseal` only. */
  readonly timestampSkewSec: number
  /**
   * Milliseconds added to `Date.now()` before flooring.
   * @default 0
   */
  readonly localtimeOffsetMsec?: number | undefined
  /** Synchronous serializer replacing the default strict JSON encoder. Must return a well-formed UTF-16 string. */
  readonly encode?: ((data: unknown) => string) | undefined
  /** Deserializer (may be async) replacing the default JSON parser. Runs only after authentication and TTL checks. */
  readonly decode?: ((data: string) => unknown) | undefined
}

/**
 * String password (stretched with PBKDF2-HMAC-SHA1) or raw key buffer (`Uint8Array`).
 *
 * Raw key buffers must be exact cipher key length for encryption (`32` bytes for `aes-256-cbc`, `16` bytes for
 * `aes-128-ctr`) and at least `32` bytes for integrity.
 */
export type Password = Uint8Array | string

/** Structured password shapes for key rotation and separate encryption/integrity keys. */
export declare namespace password {
  /** Single password for both steps, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  type Secret = Readonly<{ id?: string | undefined; secret: Password }>
  /** Separate encryption and integrity passwords, with an optional `[A-Za-z0-9_]` key ID for {@link seal}. */
  type Specific = Readonly<{ id?: string | undefined; encryption: Password; integrity: Password }>
  /**
   * Map of key IDs to passwords for {@link unseal} (`default` handles tickets without an ID).
   * Only own properties are consulted; empty-string or `undefined` entries count as missing at runtime. Never pass a
   * `seal` password object (`{ id, secret }` or `{ encryption, integrity }`) directly to `unseal`.
   */
  type Hash = Readonly<{ [id: string]: Password | Secret | Specific }>
}

/**
 * Frozen `@hapi/iron`-compatible default options (`aes-256-cbc`, `sha256`, 1 PBKDF2 iteration, no TTL, 60s skew).
 * Copy with object spread to customize.
 */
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

interface LegacySpec {
  readonly algorithm: { name: string; hash?: string }
  readonly keyLength: number
}

interface ParsedStep extends LegacySpec {
  readonly password: string | Bytes
  readonly saltBits: number
  readonly iterations: number
}

type LegacyFields = [
  prefix: string,
  id: string,
  cipherSalt: string,
  iv: string,
  ciphertext: string,
  expiration: string,
  macSalt: string,
  hmac: string,
]

const CIPHERS: Record<EncryptionAlgorithm, LegacySpec> = {
  'aes-128-ctr': { algorithm: { name: 'AES-CTR' }, keyLength: 16 },
  'aes-256-cbc': { algorithm: { name: 'AES-CBC' }, keyLength: 32 },
}

const MACS: Record<IntegrityAlgorithm, LegacySpec> = {
  'sha256': { algorithm: { name: 'HMAC', hash: 'SHA-256' }, keyLength: 32 },
}

const IV_BYTES = 16
// WebCrypto getRandomValues is capped at 65,536 bytes (524,288 bits) per call.
const MAX_SALT_BITS = 524_288
const LEGACY_ID_RE = /^[A-Za-z0-9_]*$/
const EXPIRATION_RE = /^[1-9]\d*$/

/**
 * Seals `value` into an `Fe26.2` ticket.
 *
 * Rejects with {@link IronError} (`ENCODE` or `UNSUPPORTED`), or `TypeError`/`RangeError` for invalid password or
 * options.
 */
export async function seal(
  value: unknown,
  password: Password | password.Secret | password.Specific,
  options: SealOptions,
): Promise<string> {
  assertWebCrypto()
  const steps = parseSteps(options)
  const { id = '', encryption, integrity } = parsePasswords(password, true)
  try {
    if (typeof id !== 'string' || !LEGACY_ID_RE.test(id)) throw argError(typeof id === 'string', 'Invalid password id')

    const { ttl, localtimeOffsetMsec, encode = stringifyStrict } = options
    if (!Number.isFinite(ttl) || ttl < 0) throw argError(typeof ttl === 'number', 'Bad options: ttl')
    const expiresAt = Math.floor(readClock(localtimeOffsetMsec) + ttl)
    if (!Number.isSafeInteger(expiresAt) || (ttl > 0 && expiresAt < 1)) throw new RangeError('Bad options: ttl')
    const expiration = ttl > 0 ? String(expiresAt) : ''
    if (typeof encode !== 'function') throw new TypeError('Bad options: encode')

    const cipher = parseStep('seal', steps.encryption, encryption, CIPHERS)
    const mac = parseStep('seal', steps.integrity, integrity, MACS)
    const payload = encodePayload(encode, value)

    try {
      const cipherSalt = generateSalt(cipher)
      const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))
      const macSalt = generateSalt(mac)

      const getBaseKey = sharedPbkdf2BaseKey(cipher.password, mac.password)

      const [cipherKey, macKey] = await Promise.all([
        deriveLegacyKey(cipher, cipherSalt, 'encrypt', getBaseKey),
        deriveLegacyKey(mac, macSalt, 'sign', getBaseKey),
      ])

      const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(cipherParams(cipher.algorithm.name, iv), cipherKey, payload),
      )
      const base = `Fe26.2*${id}*${cipherSalt}*${encodeBase64url(iv)}*${encodeBase64url(ciphertext)}*${expiration}`
      const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, encodeUtf8(base)))
      return `${base}*${macSalt}*${encodeBase64url(hmac)}`
    } catch (cause) {
      throw new IronError('UNSUPPORTED', 'Failed to seal ticket', { cause })
    }
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

/**
 * Unseals an `Fe26.2` ticket.
 *
 * Accepts a single {@link Password} (applied to any ticket ID) or a {@link password.Hash} map keyed by ID (`default`
 * for tickets without an ID; empty-string or `undefined` entries count as missing). Enforces no maximum ticket length;
 * bound untrusted input before calling `unseal`.
 *
 * Rejects in strict precedence order:
 * 1. `UNSUPPORTED`: `WebCrypto API is not available`.
 * 2. `TypeError`/`RangeError`: invalid `timestampSkewSec`, `localtimeOffsetMsec`, `decode`, or step objects.
 * 3. `MALFORMED`: `Incorrect number of sealed components`, `Wrong mac prefix`, or `Invalid expiration`.
 * 4. `UNRECOGNIZED`: `Cannot find password: <id>` (`default` when the ticket has no ID).
 * 5. `TypeError`/`RangeError`: invalid resolved password or step options.
 * 6. `INTEGRITY`: `Bad hmac value` (tampered ticket or wrong integrity key/settings; `NotSupportedError` throws `UNSUPPORTED`).
 * 7. `EXPIRED`: `Expired seal` (checked after HMAC, unlike `@hapi/iron`).
 * 8. `INTEGRITY`: `Bad encrypted value` (wrong encryption key/settings or invalid IV/ciphertext; `NotSupportedError` throws `UNSUPPORTED`).
 * 9. `DECODE`: `Failed parsing sealed object JSON` (invalid UTF-8/JSON or `decode` threw; wrong `aes-128-ctr` keys
 *    typically surface here).
 *
 * @example Key rotation
 * ```ts
 * import { defaults, seal, unseal } from 'iron-webcrypto/legacy'
 *
 * const ticket = await seal({ user: 42 }, { id: 'k2', secret: newPassword }, defaults)
 * const value = await unseal(ticket, { default: oldPassword, k2: newPassword }, defaults)
 * ```
 */
export async function unseal(
  ticket: string,
  password: Password | Readonly<Record<string, Password | password.Secret | password.Specific | undefined>>,
  options: SealOptions,
): Promise<unknown> {
  assertWebCrypto()
  const steps = parseSteps(options)
  const { timestampSkewSec, localtimeOffsetMsec, decode = parseJson } = options
  if (!Number.isFinite(timestampSkewSec)) {
    throw argError(typeof timestampSkewSec === 'number', 'Bad options: timestampSkewSec')
  }
  const now = readClock(localtimeOffsetMsec)
  if (typeof decode !== 'function') throw new TypeError('Bad options: decode')

  const fields = typeof ticket === 'string' ? ticket.split('*', 9) : []
  if (fields.length !== 8) throw new IronError('MALFORMED', 'Incorrect number of sealed components')
  const [prefix, id, cipherSalt, iv, ciphertext, expiration, macSalt, hmac] = fields as LegacyFields
  if (prefix !== 'Fe26.2') throw new IronError('MALFORMED', 'Wrong mac prefix')
  if (expiration !== '' && !EXPIRATION_RE.test(expiration)) throw new IronError('MALFORMED', 'Invalid expiration')

  const { encryption, integrity } = parsePasswords(lookupPassword(password, id), false)
  try {
    const mac = parseStep('unseal', steps.integrity, integrity, MACS)
    const cipher = parseStep('unseal', steps.encryption, encryption, CIPHERS)

    const getBaseKey = sharedPbkdf2BaseKey(mac.password, cipher.password)

    // Enforce canonical 32-byte HMAC encoding and an empty macSalt for raw key buffers (macSalt is outside the HMAC).
    const tag = decodeCanonicalBase64url(hmac)
    let valid = false
    if (tag && tag.length === mac.keyLength && (typeof mac.password === 'string' || macSalt === '')) {
      try {
        // Slice everything before `*<macSalt>*<hmac>` (2 = the two `*` delimiters).
        const base = ticket.slice(0, ticket.length - macSalt.length - hmac.length - 2)
        const macKey = await deriveLegacyKey(mac, macSalt, 'verify', getBaseKey)
        valid = await crypto.subtle.verify('HMAC', macKey, tag, encodeUtf8(base))
      } catch (cause) {
        if (cause instanceof Error && cause.name === 'NotSupportedError') {
          throw new IronError('UNSUPPORTED', 'Failed to unseal ticket', { cause })
        }
        // Treat other WebCrypto errors as authentication failures.
      }
    }
    if (!valid) throw new IronError('INTEGRITY', 'Bad hmac value')

    if (expiration !== '' && Number(expiration) <= now - timestampSkewSec * 1000) {
      throw new IronError('EXPIRED', 'Expired seal')
    }

    let plaintext: ArrayBuffer
    try {
      const cipherKey = await deriveLegacyKey(cipher, cipherSalt, 'decrypt', getBaseKey)
      const params = cipherParams(cipher.algorithm.name, decodeBase64url(iv))
      plaintext = await crypto.subtle.decrypt(params, cipherKey, decodeBase64url(ciphertext))
    } catch (cause) {
      if (cause instanceof Error && cause.name === 'NotSupportedError') {
        throw new IronError('UNSUPPORTED', 'Failed to unseal ticket', { cause })
      }
      throw new IronError('INTEGRITY', 'Bad encrypted value')
    }

    try {
      return await decode(decodeUtf8(plaintext))
    } catch (cause) {
      throw new IronError('DECODE', 'Failed parsing sealed object JSON', { cause })
    }
  } finally {
    zeroSecret(encryption)
    zeroSecret(integrity)
  }
}

function parseSteps(options: unknown): { encryption: Record<string, unknown>; integrity: Record<string, unknown> } {
  if (!isObject(options)) throw new TypeError('Bad options')
  const { encryption, integrity } = options
  if (!isObject(encryption) || !isObject(integrity)) throw new TypeError('Bad options')
  return { encryption, integrity }
}

function readClock(offset = 0): number {
  const now = typeof offset === 'number' ? Math.floor(Date.now() + offset) : NaN
  if (now >= 0 && now < 2 ** 53) return now
  throw argError(typeof offset === 'number', 'Bad options: localtimeOffsetMsec')
}

function lookupPassword(password: unknown, id: string): unknown {
  if (!isObject(password)) return password
  const name = id || 'default'
  const entry = Object.hasOwn(password, name) ? password[name] : undefined
  if (!entry) {
    if (!LEGACY_ID_RE.test(name)) throw new IronError('UNRECOGNIZED', 'Cannot find password: [invalid]')
    const label = name.length > 64 ? `${name.slice(0, 64)}...` : name
    throw new IronError('UNRECOGNIZED', `Cannot find password: ${label}`)
  }
  return entry
}

function parsePasswords(
  password: unknown,
  readId: boolean,
): { id: unknown; encryption: string | Bytes; integrity: string | Bytes } {
  if (!isObject(password)) {
    const single = parsePasswordValue(password)
    return { id: undefined, encryption: single, integrity: single }
  }
  const id = readId ? password.id : undefined
  const { secret } = password
  if (secret != null) {
    const single = parsePasswordValue(secret)
    return { id, encryption: single, integrity: single }
  }
  const encryption = parsePasswordValue(password.encryption)
  try {
    return { id, encryption, integrity: parsePasswordValue(password.integrity) }
  } catch (error) {
    zeroSecret(encryption)
    throw error
  }
}

function parsePasswordValue(password: unknown): string | Bytes {
  const value = typeof password === 'string' ? password : copyBytes(password)
  if (!value?.length) throw argError(value !== undefined, 'Empty password')
  return value
}

function parseStep(
  op: 'seal' | 'unseal',
  step: Record<string, unknown>,
  password: string | Bytes,
  specs: Record<string, LegacySpec>,
): ParsedStep {
  const { algorithm: name } = step
  const spec = typeof name === 'string' && Object.hasOwn(specs, name) ? specs[name] : undefined
  if (!spec) {
    throw argError(
      typeof name === 'string',
      `Unknown algorithm: ${typeof name === 'string' ? name : formatValue(name)}`,
    )
  }

  if (typeof password !== 'string') {
    if (password.length < spec.keyLength) throw new RangeError('Key buffer (password) too small')
    // WebCrypto selects AES-128/192/256 by key length, so an oversized encryption buffer would change the cipher.
    if (spec.algorithm.name !== 'HMAC' && password.length > spec.keyLength) {
      throw new RangeError('Key buffer (password) too large')
    }
    return { ...spec, password, saltBits: 0, iterations: 0 }
  }

  const { minPasswordlength, iterations } = step
  assertInt(minPasswordlength, 0, Number.MAX_SAFE_INTEGER, 'Bad options: minPasswordlength')
  if (password.length < minPasswordlength) {
    throw new RangeError(`Password string too short (min ${minPasswordlength} characters required)`)
  }

  let saltBits = 0
  if (op === 'seal') {
    const rawSaltBits = step.saltBits
    if (!rawSaltBits) throw argError(typeof rawSaltBits === 'number', 'Missing salt and saltBits options')
    assertInt(rawSaltBits, 1, MAX_SALT_BITS, 'Bad options: saltBits')
    saltBits = rawSaltBits
  }
  assertInt(iterations, 1, MAX_UINT32, 'Bad options: iterations')
  return { ...spec, password, saltBits, iterations }
}

function generateSalt({ password, saltBits }: ParsedStep): string {
  if (typeof password !== 'string') return ''
  return encodeHex(crypto.getRandomValues(new Uint8Array(Math.ceil(saltBits / 8))))
}

// Do not zero the encoded password after importKey: some WebCrypto implementations (e.g. webcrypto-core 1.7.x in
// Next.js 12.2-13.4.4 edge runtimes) retain a view of the imported buffer rather than copying it.
function importPbkdf2BaseKey(password: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', encodeUtf8(password), 'PBKDF2', false, ['deriveKey'])
}

function sharedPbkdf2BaseKey(a: string | Bytes, b: string | Bytes): (() => Promise<CryptoKey>) | undefined {
  if (typeof a !== 'string' || a !== b) return undefined
  let shared: Promise<CryptoKey> | undefined
  return () => (shared ??= importPbkdf2BaseKey(a))
}

async function deriveLegacyKey(
  step: ParsedStep,
  salt: string,
  usage: KeyUsage,
  getBaseKey?: () => Promise<CryptoKey>,
): Promise<CryptoKey> {
  const { algorithm, keyLength, password, iterations } = step
  if (typeof password !== 'string') return await crypto.subtle.importKey('raw', password, algorithm, false, [usage])
  const passwordKey = await (getBaseKey ? getBaseKey() : importPbkdf2BaseKey(password))
  return await crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-1', salt: encodeUtf8(salt), iterations },
    passwordKey,
    { ...algorithm, length: keyLength * 8 },
    false,
    [usage],
  )
}

function encodePayload(encode: (value: unknown) => string, value: unknown): Bytes {
  let text: unknown
  try {
    text = encode(value)
  } catch (cause) {
    throw new IronError('ENCODE', 'Data is not JSON serializable', { cause })
  }
  if (typeof text !== 'string' || !text.isWellFormed()) {
    throw new IronError('ENCODE', 'Data is not JSON serializable')
  }
  return encodeUtf8(text)
}

function zeroSecret(value: string | Bytes): void {
  if (typeof value !== 'string') value.fill(0)
}
