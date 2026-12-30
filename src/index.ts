/**
 * Seals values into encrypted, authenticated `Fe26.3` tickets and unseals them back.
 *
 * Start with {@link createSealer}. For `Fe26.2` tickets produced by `@hapi/iron` or `iron-webcrypto` v1/v2, import
 * from `iron-webcrypto/legacy`.
 *
 * @example
 * ```ts
 * import { createSealer } from 'iron-webcrypto'
 *
 * const sealer = await createSealer(
 *   { secret: crypto.getRandomValues(new Uint8Array(32)), kdf: 'hkdf-sha256' },
 *   { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
 * )
 *
 * const ticket = await sealer.seal({ user: 42 })
 * const value = await sealer.unseal(ticket) // { user: 42 }
 * ```
 *
 * @module
 */

import { type Algorithm, probeSuite, resolveSuite, type Suite } from './algorithms.ts'
import { type Codec, json } from './codec.ts'
import { type Bytes, decodeCanonicalBase64url, encodeBase64url } from './encoding.ts'
import { assertWebCrypto, IronError } from './errors.ts'
import { deriveKeyMaterial, importKeys, type Key, type MasterKey, NONCE_BYTES } from './keys.ts'
import { argError, assertNonNegativeInt, copyBytes, formatValue, isObject, toBytes, toList } from './validate.ts'

export type { Aead, Algorithm, Cipher, Hash, Mac } from './algorithms.ts'
export { type Codec, json } from './codec.ts'
export { IronError, type IronErrorCode } from './errors.ts'
export type { Argon2Options, Key, KeyKdf, Pbkdf2Options } from './keys.ts'

/**
 * Additional authenticated data (AAD) bound to a ticket without being stored inside it.
 *
 * May be a single part or an array of parts (each a well-formed string or `Uint8Array` shorter than `2^32` bytes).
 * Part boundaries are length-prefixed, so `['ab', 'c']` and `['a', 'bc']` are distinct; empty parts are significant,
 * whereas an empty array is equivalent to omitting `aad`.
 */
export type Aad = string | Uint8Array | readonly (string | Uint8Array)[]

/**
 * Options for {@link createSealer}. Only `algorithm` is required; `undefined` properties act as omitted and unknown
 * option names are ignored.
 */
export interface SealerOptions {
  /** Algorithm or non-empty list of algorithms. The first seals; all are accepted when unsealing. */
  algorithm: Algorithm | readonly [Algorithm, ...Algorithm[]]
  /**
   * Default ticket lifetime in milliseconds (non-negative integer). `0` produces non-expiring tickets.
   * @default 0
   */
  ttl?: number | undefined
  /** Sealer-wide AAD parts prepended before any per-call `aad`. */
  aad?: Aad | undefined
  /**
   * Grace period after expiration in milliseconds to tolerate clock skew between servers (non-negative integer).
   * @default 60_000
   */
  clockTolerance?: number | undefined
  /**
   * Maximum ticket length in UTF-16 code units (non-negative integer).
   * `seal` rejects longer outputs with `ENCODE`; `unseal` rejects longer inputs immediately with `MALFORMED`.
   * @default 65_536
   */
  maxLength?: number | undefined
  /**
   * Payload serializer/deserializer.
   * @default json
   */
  codec?: Codec | undefined
  /**
   * Clock function returning milliseconds (not seconds) since Unix epoch as a non-negative safe integer.
   * Called only when sealing with `ttl > 0` or unsealing an authentic expiring ticket, not during `createSealer`.
   * @default Date.now
   */
  now?: (() => number) | undefined
}

/** Per-call options for {@link Sealer.seal}. */
export interface SealOptions {
  /** Overrides the sealer's default `ttl` for this ticket (`0` disables expiration). */
  ttl?: number | undefined
  /** Additional AAD parts appended after the sealer's `aad`. */
  aad?: Aad | undefined
}

/** Per-call options for {@link Sealer.unseal}. */
export interface UnsealOptions {
  /** Per-call AAD parts matching those passed to `seal` (appended after the sealer's `aad`). */
  aad?: Aad | undefined
}

/** Stateless ticket sealer and unsealer returned by {@link createSealer}. Safe to share and destructure. */
export interface Sealer {
  /**
   * Seals `value` using the primary key and primary algorithm.
   *
   * Rejects with {@link IronError} (`ENCODE` or `UNSUPPORTED`), or with `TypeError`/`RangeError` for invalid options,
   * invalid clock output, or expiration `>= 2^53`.
   */
  readonly seal: (value: unknown, options?: SealOptions) => Promise<string>
  /**
   * Authenticates, checks expiration, and decodes `ticket`.
   *
   * The result is `unknown` and may have been sealed by an older release of your code; validate its shape before use.
   *
   * Rejects with {@link IronError} in strict precedence order:
   * 1. `MALFORMED`: Invalid format, non-canonical body, or length exceeding `maxLength`.
   * 2. `UNRECOGNIZED`: Unknown algorithm code or key ID.
   * 3. `INTEGRITY`: Authentication failure (tampering, wrong secret/KDF/AAD, or crypto error).
   * 4. `EXPIRED`: Authentic ticket past its expiration plus `clockTolerance`.
   * 5. `DECODE`: Codec failed to decode the authenticated payload.
   *
   * Rejects with `TypeError`/`RangeError` only for invalid `options` or clock output, never for ticket input.
   */
  readonly unseal: (ticket: string, options?: UnsealOptions) => Promise<unknown>
  /**
   * Returns `true` if `ticket` was not sealed with the primary key and primary algorithm.
   *
   * Performs a prefix check only and does not authenticate `ticket`; call it only on tickets that already unsealed.
   * Never throws.
   */
  readonly needsReseal: (ticket: string) => boolean
}

// Wire format: `Fe26.3*<key-id>*<alg-code>*<expiration>*<nonce>*<body>`
const KEY_ID_RE = /^[A-Za-z0-9_-]{0,32}$/
const CODE_RE = /^[A-Za-z0-9._-]+$/
const EXPIRATION_RE = /^[1-9]\d{0,15}$/
const NONCE_B64_LENGTH = (NONCE_BYTES * 4) / 3
const MAX_AAD_PART_BYTES = 2 ** 32
const EMPTY_BYTES = /* @__PURE__ */ new Uint8Array(0)
const EMPTY_BYTES_LIST: Bytes[] = []

/**
 * Creates a stateless {@link Sealer}.
 *
 * The first key and first algorithm are used for sealing; all configured keys and algorithms are accepted when
 * unsealing, enabling zero-downtime key and algorithm rotation.
 *
 * All arguments are read and validated synchronously before the first `await`, after which every key's KDF runs
 * sequentially and every unique algorithm is self-tested so configuration and runtime errors surface at startup.
 *
 * Rejects with `TypeError`/`RangeError` for invalid arguments, or {@link IronError} (`UNSUPPORTED`) when WebCrypto
 * is unavailable or cannot run a configured algorithm or KDF (with the WebCrypto error on `cause`).
 *
 * @example Key rotation
 * ```ts
 * const sealer = await createSealer(
 *   [
 *     { id: 'k2', secret: newSecret, kdf: 'hkdf-sha256' }, // seals new tickets
 *     { secret: oldSecret, kdf: 'hkdf-sha256' }, // still unseals tickets sealed with the old key
 *   ],
 *   { algorithm: 'aes-256-gcm', ttl: 60 * 60 * 1000 },
 * )
 * ```
 */
export async function createSealer(keys: Key | readonly [Key, ...Key[]], options: SealerOptions): Promise<Sealer> {
  assertWebCrypto()
  if (!isObject(options)) throw new TypeError('options must be an object')

  const {
    algorithm,
    ttl = 0,
    aad = [],
    clockTolerance = 60_000,
    maxLength = 65_536,
    codec = json,
    now = () => Date.now(),
  } = options

  const suites = new Map<string, Suite>()
  const seenAlgs = new Set<Algorithm>()
  let sealingSuite: Suite | undefined
  for (const alg of toList(algorithm)) {
    if (seenAlgs.has(alg)) continue
    const suite = resolveSuite(alg)
    seenAlgs.add(alg)
    sealingSuite ??= suite
    suites.set(suite.code, suite)
  }
  if (!sealingSuite) throw new RangeError('algorithm must not be empty')

  assertNonNegativeInt(ttl, 'ttl')
  const sealerAadFramed = frameAadParts(parseAad(aad))
  assertNonNegativeInt(clockTolerance, 'clockTolerance')
  assertNonNegativeInt(maxLength, 'maxLength')

  const { encode, decode } = isObject(codec) ? codec : {}
  if (typeof encode !== 'function' || typeof decode !== 'function') {
    throw new TypeError('codec must provide encode and decode functions')
  }
  if (typeof now !== 'function') throw new TypeError('now must be a function')

  const isDefaultJson = codec === json
  const masterKeys = await importKeys(keys)
  if (suites.size === 1) {
    await probeSuite(sealingSuite)
  } else {
    const results = await Promise.allSettled([...suites.values()].map(probeSuite))
    for (const result of results) {
      if (result.status === 'rejected') throw result.reason
    }
  }

  const sealingKey = masterKeys[0]!
  const keyMap = new Map(masterKeys.map((key) => [key.id, key]))
  const sealingPrefix = `Fe26.3*${sealingKey.id}*${sealingSuite.code}*`

  return {
    async seal(value, callOptions) {
      let lifetime = ttl
      let callAadParts = EMPTY_BYTES_LIST
      if (callOptions !== undefined) {
        if (!isObject(callOptions)) throw new TypeError('options must be an object')
        const { ttl: optTtl, aad: callAad } = callOptions
        if (optTtl !== undefined) {
          assertNonNegativeInt(optTtl, 'ttl')
          lifetime = optTtl
        }
        if (callAad !== undefined) callAadParts = parseAad(callAad)
      }
      const payload = encodePayload(codec, encode, value, isDefaultJson)

      let expiration = ''
      if (lifetime > 0) {
        const expiresAt = readClock(now) + lifetime
        if (!Number.isSafeInteger(expiresAt)) throw new RangeError('expiration must be less than 2^53 milliseconds')
        expiration = String(expiresAt)
      }

      const bodyB64Length = Math.ceil((sealingSuite.bodyLength(payload.length) * 4) / 3)
      const ticketLength = sealingPrefix.length + expiration.length + 1 + NONCE_B64_LENGTH + 1 + bodyB64Length
      if (ticketLength > maxLength) {
        throw new IronError('ENCODE', `Ticket length ${ticketLength} exceeds maxLength ${maxLength}`)
      }

      try {
        const nonceBytes = crypto.getRandomValues(new Uint8Array(NONCE_BYTES))
        const header = `${sealingPrefix}${expiration}*${encodeBase64url(nonceBytes)}`
        const associatedData = buildAssociatedData(header, header.length, sealerAadFramed, callAadParts)
        const body = await runSuite('encrypt', sealingSuite, sealingKey, nonceBytes, payload, associatedData)
        return `${header}*${encodeBase64url(body)}`
      } catch (cause) {
        throw new IronError('UNSUPPORTED', 'Failed to seal ticket', { cause })
      }
    },

    async unseal(ticket, callOptions) {
      let callAadParts = EMPTY_BYTES_LIST
      if (callOptions !== undefined) {
        if (!isObject(callOptions)) throw new TypeError('options must be an object')
        const { aad: callAad } = callOptions
        if (callAad !== undefined) callAadParts = parseAad(callAad)
      }

      if (typeof ticket !== 'string') throw new IronError('MALFORMED', 'Malformed Fe26.3 ticket')
      if (ticket.length > maxLength) throw new IronError('MALFORMED', 'Ticket length exceeds maxLength')
      if (!ticket.startsWith('Fe26.3*')) throw new IronError('MALFORMED', 'Malformed Fe26.3 ticket')

      const keyIdEnd = ticket.indexOf('*', 7)
      const codeEnd = keyIdEnd === -1 ? -1 : ticket.indexOf('*', keyIdEnd + 1)
      const expEnd = codeEnd === -1 ? -1 : ticket.indexOf('*', codeEnd + 1)
      const nonceEnd = expEnd === -1 ? -1 : ticket.indexOf('*', expEnd + 1)
      if (nonceEnd === -1 || nonceEnd - expEnd !== NONCE_B64_LENGTH + 1 || nonceEnd + 1 >= ticket.length) {
        throw new IronError('MALFORMED', 'Malformed Fe26.3 ticket')
      }

      const keyId = ticket.slice(7, keyIdEnd)
      const code = ticket.slice(keyIdEnd + 1, codeEnd)
      const expiration = ticket.slice(codeEnd + 1, expEnd)

      const suite = suites.get(code)
      const key = keyMap.get(keyId)
      if ((!key && !KEY_ID_RE.test(keyId)) || (!suite && !CODE_RE.test(code))) {
        throw new IronError('MALFORMED', 'Malformed Fe26.3 ticket')
      }

      let expiresAt = 0
      if (expiration !== '') {
        if (!EXPIRATION_RE.test(expiration) || !Number.isSafeInteger((expiresAt = Number(expiration)))) {
          throw new IronError('MALFORMED', 'Malformed Fe26.3 ticket')
        }
      }

      // Reject non-canonical base64url so each authentic ticket has a single textual representation.
      const nonceBytes = decodeCanonicalBase64url(ticket.slice(expEnd + 1, nonceEnd))
      const body = nonceBytes ? decodeCanonicalBase64url(ticket.slice(nonceEnd + 1)) : undefined
      if (!nonceBytes || !body) throw new IronError('MALFORMED', 'Malformed Fe26.3 ticket')

      if (!suite) throw new IronError('UNRECOGNIZED', `Unrecognized algorithm code ${formatValue(code)}`)
      if (!key) {
        throw new IronError(
          'UNRECOGNIZED',
          keyId ? `Unrecognized key id ${formatValue(keyId)}` : 'Unrecognized ticket without key id',
        )
      }
      if (body.length < suite.bodyLength(0)) throw new IronError('INTEGRITY', 'Ticket failed authentication')

      let payload: Bytes
      try {
        const associatedData = buildAssociatedData(ticket, nonceEnd, sealerAadFramed, callAadParts)
        payload = await runSuite('decrypt', suite, key, nonceBytes, body, associatedData)
      } catch {
        // Omit cause so authentication failures never leak oracle details.
        throw new IronError('INTEGRITY', 'Ticket failed authentication')
      }

      // Check expiration only after authentication so forged tickets cannot probe server time.
      if (expiresAt !== 0 && expiresAt <= readClock(now) - clockTolerance) {
        throw new IronError('EXPIRED', 'Ticket has expired')
      }

      try {
        return await decode.call(codec, payload)
      } catch (cause) {
        throw new IronError('DECODE', 'Failed to decode payload', { cause })
      }
    },

    needsReseal(ticket) {
      return typeof ticket !== 'string' || !ticket.startsWith(sealingPrefix)
    },
  }
}

/** Length-prefixes a list of AAD parts into `(BE32(part.length) || part)*`. */
function frameAadParts(parts: Bytes[]): Bytes {
  if (parts.length === 0) return EMPTY_BYTES
  const out = new Uint8Array(aadPartsLength(parts))
  writeAadParts(out, 0, parts)
  return out
}

/** Encodes `UTF8(header) || 0x00 || framedSealerAad || (BE32(part.length) || part)*` in a single allocation. */
function buildAssociatedData(header: string, headerLen: number, sealerAadFramed: Bytes, callAadParts: Bytes[]): Bytes {
  // Header is strictly ASCII ([A-Za-z0-9._*-]), so headerLen equals its UTF-8 byte length.
  const out = new Uint8Array(headerLen + 1 + sealerAadFramed.length + aadPartsLength(callAadParts))
  for (let i = 0; i < headerLen; i++) out[i] = header.charCodeAt(i)
  let offset = headerLen + 1 // out[headerLen] is 0x00
  if (sealerAadFramed.length > 0) {
    out.set(sealerAadFramed, offset)
    offset += sealerAadFramed.length
  }
  if (callAadParts.length > 0) writeAadParts(out, offset, callAadParts)
  return out
}

function aadPartsLength(parts: Bytes[]): number {
  let total = 0
  for (const part of parts) total += 4 + part.length
  return total
}

function writeAadParts(out: Bytes, offset: number, parts: Bytes[]): void {
  for (const part of parts) {
    const len = part.length
    out[offset] = len >>> 24
    out[offset + 1] = len >>> 16
    out[offset + 2] = len >>> 8
    out[offset + 3] = len
    out.set(part, offset + 4)
    offset += 4 + len
  }
}

async function runSuite(
  op: 'encrypt' | 'decrypt',
  suite: Suite,
  key: MasterKey,
  nonce: Bytes,
  data: Bytes,
  associatedData: Bytes,
): Promise<Bytes> {
  const keyMaterial = await deriveKeyMaterial(key, nonce, associatedData, suite.keyMaterialLength)
  try {
    return await suite[op](keyMaterial, data, associatedData)
  } finally {
    keyMaterial.fill(0)
  }
}

function encodePayload(
  codec: unknown,
  encode: (this: unknown, value: unknown) => unknown,
  value: unknown,
  isDefaultJson: boolean,
): Bytes {
  let payload: unknown
  try {
    payload = encode.call(codec, value)
  } catch (cause) {
    throw new IronError('ENCODE', 'Failed to encode payload', { cause })
  }
  if (isDefaultJson) return payload as Bytes
  const bytes = copyBytes(payload)
  if (bytes) return bytes
  throw new IronError('ENCODE', 'Codec encode must return a Uint8Array')
}

function readClock(now: () => number): number {
  let time: unknown
  try {
    time = now()
  } catch (cause) {
    throw new TypeError('now threw an error', { cause })
  }
  if (typeof time === 'number' && Number.isSafeInteger(time) && time >= 0) return time
  throw argError(typeof time === 'number', `now must return a non-negative safe integer, got ${formatValue(time)}`)
}

function parseAad(aad: unknown): Bytes[] {
  return toList(aad as Aad).map((part) => {
    const bytes = toBytes(part, 'aad', 'a string, Uint8Array, or array of them')
    if (bytes.length >= MAX_AAD_PART_BYTES) throw new RangeError('aad part must be shorter than 2^32 bytes')
    return bytes
  })
}
