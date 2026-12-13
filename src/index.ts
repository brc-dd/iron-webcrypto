/**
 * Seals values into compact, URL-safe, authenticated and encrypted `Fe26.3` tickets, and unseals them back.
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

import { type Algorithm, resolveSuite, type Suite, timingSafeEqual } from './algorithms.ts'
import { type Codec, json } from './codec.ts'
import { type Bytes, concat, decodeCanonicalBase64url, encodeBase64url, encodeUtf8 } from './encoding.ts'
import { assertWebCrypto, IronError } from './errors.ts'
import { deriveKeyMaterial, formatKeyName, importKeys, type Key, type MasterKey } from './keys.ts'
import { argError, asList, formatValue, isObject, requireNonNegInt, toBytes } from './validate.ts'

export type { Aead, Algorithm, Cipher, Hash, Mac } from './algorithms.ts'
export { type Codec, json } from './codec.ts'
export { IronError, type IronErrorCode } from './errors.ts'
export type { Argon2Options, Key, KeyKdf, Pbkdf2Options } from './keys.ts'

/** Additional authenticated data bound to a ticket: a single part or a list of parts (UTF-8 strings or bytes). */
export type Aad = string | Uint8Array | readonly (string | Uint8Array)[]

/** Configuration for {@link createSealer}. Only `algorithm` is required. */
export interface SealerOptions {
  /** Primary algorithm used for sealing; any listed algorithm is accepted when unsealing. */
  algorithm: Algorithm | readonly [Algorithm, ...Algorithm[]]
  /**
   * Default ticket lifetime in milliseconds (`0` disables expiration).
   * @default 0
   */
  ttl?: number | undefined
  /** Sealer-wide additional authenticated data bound to every ticket (not stored in the ticket). */
  aad?: Aad | undefined
  /**
   * Grace window past expiration during which a ticket is still accepted, in milliseconds.
   * @default 60_000
   */
  clockTolerance?: number | undefined
  /**
   * Maximum allowed ticket length in characters for both `seal` and `unseal`.
   * @default 65_536
   */
  maxLength?: number | undefined
  /**
   * Payload serializer and deserializer.
   * @default json
   */
  codec?: Codec | undefined
  /**
   * Clock source returning milliseconds since the Unix epoch.
   * @default Date.now
   */
  now?: (() => number) | undefined
}

/** Per-call options for {@link Sealer.seal}. */
export interface SealOptions {
  /** Overrides the sealer's default `ttl` for this ticket. */
  ttl?: number | undefined
  /** Additional authenticated data appended after the sealer's `aad`. */
  aad?: Aad | undefined
}

/** Per-call options for {@link Sealer.unseal}. */
export interface UnsealOptions {
  /** Additional authenticated data appended after the sealer's `aad`. */
  aad?: Aad | undefined
}

/** Configured ticket sealer and unsealer. */
export interface Sealer {
  /** Seals `value` using the primary key and primary algorithm. */
  seal(value: unknown, options?: SealOptions): Promise<string>
  /** Verifies, decrypts, and decodes `ticket` using the key and algorithm named in its header. */
  unseal(ticket: string, options?: UnsealOptions): Promise<unknown>
  /** Returns `true` if `ticket` was not sealed with the current primary key and algorithm. */
  needsReseal(ticket: string): boolean
}

type TicketFields = [prefix: string, keyId: string, code: string, expiration: string, nonce: string, body: string]

// Fe26.3*<keyId>*<algorithmCode>*<expiration>*<nonce>*<body>
const TICKET_RE = /^Fe26\.3\*[\w-]{0,32}\*[^*]*\*(?:[1-9]\d{0,15})?\*[\w-]{32}\*[\w-]+$/
const NONCE_BYTES = 24
const MAX_AAD_PART_BYTES = 2 ** 32

/**
 * Creates a {@link Sealer}. The first key and first algorithm are used for sealing; all configured keys and
 * algorithms are accepted when unsealing to support zero-downtime rotation.
 *
 * Validates all keys and options upfront and self-tests every key/algorithm pair so unsupported runtime
 * primitives fail immediately with `IronError('UNSUPPORTED')`.
 */
export async function createSealer(keys: Key | readonly [Key, ...Key[]], options: SealerOptions): Promise<Sealer> {
  assertWebCrypto()
  if (!isObject(options)) throw new TypeError('options must be an object')

  const { algorithm, ttl, clockTolerance, maxLength, aad, codec = json, now = () => Date.now() } = options
  const suites = asList(algorithm).map(resolveSuite)
  const sealingSuite = suites[0]
  if (!sealingSuite) throw new RangeError('algorithm must not be an empty list')

  const defaultTtl = requireNonNegInt(ttl, 'ttl', 0)
  const tolerance = requireNonNegInt(clockTolerance, 'clockTolerance', 60_000)
  const maxLen = requireNonNegInt(maxLength, 'maxLength', 65_536)
  const baseAad = parseAad(aad)

  const { encode, decode } = isObject(codec) ? codec : {}
  if (typeof encode !== 'function' || typeof decode !== 'function') {
    throw new TypeError('codec must have an encode and a decode function')
  }
  if (typeof now !== 'function') throw new TypeError('now must be a function')

  const masterKeys = await importKeys(keys)
  const sealingKey = masterKeys[0]!
  await runSelfTest(masterKeys, suites)

  const currentPrefix = `Fe26.3*${sealingKey.id}*${sealingSuite.code}*`

  return {
    async seal(value, call = {}) {
      if (!isObject(call)) throw new TypeError('options must be an object')
      const { ttl: callTtl, aad: callAad } = call
      const lifetime = requireNonNegInt(callTtl, 'ttl', defaultTtl)
      const aadParts = [...baseAad, ...parseAad(callAad)]
      const payload = encodePayload(() => encode.call(codec, value))

      let expiration = ''
      if (lifetime > 0) {
        const expiresAt = readClock(now) + lifetime
        if (!Number.isSafeInteger(expiresAt)) throw new RangeError('The expiration must be below 2^53 milliseconds')
        expiration = String(expiresAt)
      }

      let ticket: string
      try {
        const nonce = encodeBase64url(crypto.getRandomValues(new Uint8Array(NONCE_BYTES)))
        const header = `${currentPrefix}${expiration}*${nonce}`
        const body = await withTicketKey(
          sealingKey,
          sealingSuite,
          header,
          aadParts,
          (km, ad) => sealingSuite.encrypt(km, payload, ad),
        )
        ticket = `${header}*${encodeBase64url(body)}`
      } catch (cause) {
        throw new IronError('UNSUPPORTED', 'This runtime could not seal the ticket', { cause })
      }

      if (ticket.length > maxLen) {
        throw new IronError('ENCODE', `The ticket would have ${ticket.length} characters, and maxLength is ${maxLen}`)
      }
      return ticket
    },

    async unseal(ticket, call = {}) {
      if (!isObject(call)) throw new TypeError('options must be an object')
      const aadParts = [...baseAad, ...parseAad(call.aad)]

      // Check length before regex and base64 decoding to bound untrusted input work.
      if (typeof ticket !== 'string' || ticket.length > maxLen || !TICKET_RE.test(ticket)) {
        throw new IronError('MALFORMED', 'This is not an Fe26.3 ticket')
      }

      const [, keyId, code, expiration, , encodedBody] = ticket.split('*') as TicketFields
      const header = ticket.slice(0, ticket.lastIndexOf('*'))
      // Require canonical base64url so each ticket has a single textual representation for replay/deny lists.
      const body = decodeCanonicalBase64url(encodedBody)
      if (!body) throw new IronError('MALFORMED', 'This is not an Fe26.3 ticket')

      const suite = suites.find((s) => s.code === code)
      if (!suite) {
        throw new IronError('UNRECOGNIZED', `The ticket names the algorithm ${formatValue(code)}, which is not listed`)
      }
      const key = masterKeys.find((k) => k.id === keyId)
      if (!key) {
        throw new IronError('UNRECOGNIZED', `The ticket names ${formatKeyName(keyId)}, which is not listed`)
      }

      let payload: Bytes | undefined
      try {
        payload = await withTicketKey(key, suite, header, aadParts, (km, ad) => suite.decrypt(km, body, ad))
      } catch {
        // Treat WebCrypto decryption errors identically to authentication failures without leaking details.
      }
      if (!payload) throw new IronError('INTEGRITY', 'The ticket failed authentication')

      if (expiration !== '' && Number(expiration) <= readClock(now) - tolerance) {
        throw new IronError('EXPIRED', 'The ticket has expired')
      }

      try {
        return await decode.call(codec, payload)
      } catch (cause) {
        throw new IronError('DECODE', 'The codec could not decode the payload', { cause })
      }
    },

    needsReseal(ticket) {
      return typeof ticket !== 'string' || !ticket.startsWith(currentPrefix)
    },
  }
}

async function runSelfTest(keys: MasterKey[], suites: Suite[]): Promise<void> {
  const sample = encodeUtf8('Fe26.3')
  for (const key of keys) {
    for (const suite of suites) {
      const message = `This runtime cannot run ${suite.algorithm} with ${formatKeyName(key.id)}`
      let opened: Bytes | undefined
      try {
        opened = await withTicketKey(
          key,
          suite,
          'Fe26.3',
          [],
          async (km, ad) => await suite.decrypt(km, await suite.encrypt(km, sample, ad), ad),
        )
      } catch (cause) {
        throw new IronError('UNSUPPORTED', message, { cause })
      }
      if (!opened || !timingSafeEqual(opened, sample)) throw new IronError('UNSUPPORTED', message)
    }
  }
}

async function withTicketKey<T>(
  key: MasterKey,
  suite: Suite,
  header: string,
  aadParts: Bytes[],
  run: (keyMaterial: Bytes, associatedData: Bytes) => Promise<T>,
): Promise<T> {
  const associatedData = buildAssociatedData(header, aadParts)
  const keyMaterial = await deriveKeyMaterial(key, associatedData, suite.keyMaterialLength)
  try {
    return await run(keyMaterial, associatedData)
  } finally {
    keyMaterial.fill(0)
  }
}

/** Encodes `utf8(header) || 0x00 || (uint32be(part.length) || part)*` to prevent part-boundary ambiguity. */
function buildAssociatedData(header: string, parts: Bytes[]): Bytes {
  const chunks: Uint8Array[] = [encodeUtf8(header), new Uint8Array(1)]
  for (const part of parts) {
    const len = new Uint8Array(4)
    new DataView(len.buffer).setUint32(0, part.length)
    chunks.push(len, part)
  }
  return concat(...chunks)
}

function encodePayload(encode: () => Uint8Array): Bytes {
  try {
    const out = encode()
    if (out instanceof Uint8Array) return new Uint8Array(out)
  } catch (cause) {
    throw new IronError('ENCODE', 'The codec could not encode the value', { cause })
  }
  throw new IronError('ENCODE', 'The codec did not return a Uint8Array')
}

function readClock(now: () => number): number {
  let time: number
  try {
    time = now()
  } catch (cause) {
    throw new TypeError('now must return the time in milliseconds', { cause })
  }
  if (typeof time === 'number' && Number.isSafeInteger(time) && time >= 0) return time
  throw argError(typeof time === 'number', `now must return the time in milliseconds, not ${formatValue(time)}`)
}

function parseAad(aad: Aad | undefined): Bytes[] {
  if (aad === undefined) return []
  return asList(aad).map((part) => {
    if (ArrayBuffer.isView(part)) assertAadLength(part.byteLength)
    const bytes = toBytes(part, 'aad', 'a string, a Uint8Array, or a list of them')
    assertAadLength(bytes.length)
    return bytes
  })
}

function assertAadLength(byteLength: number): void {
  if (byteLength >= MAX_AAD_PART_BYTES) throw new RangeError('An aad part must be shorter than 2^32 bytes')
}
