/**
 * Seals a value into a compact, URL-safe ticket that is encrypted and authenticated under a secret key, and unseals
 * it again.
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

import { concatUint8Arrays } from 'uint8array-extras'
import { type Algorithm, resolveSuite, type Suite } from './algorithms.ts'
import { type Codec, json } from './codec.ts'
import { type Bytes, decodeBase64url, encodeBase64url, encodeUtf8, toBytes } from './encoding.ts'
import { IronError } from './errors.ts'
import { deriveKeyMaterial, importKeys, type Key, type MasterKey } from './keys.ts'

export type { Aead, Algorithm, Cipher, Hash, Mac } from './algorithms.ts'
export { type Codec, json } from './codec.ts'
export { IronError, type IronErrorCode } from './errors.ts'
export type { Argon2Options, Key, KeyKdf, Pbkdf2Options } from './keys.ts'

/** Context that a ticket is bound to: one part, or a list of parts. Text is taken as UTF-8. */
export type Aad = string | Uint8Array | readonly (string | Uint8Array)[]

/** The settings of a sealer. Only `algorithm` is required. */
export interface SealerOptions {
  /** The first algorithm seals. Every algorithm listed is accepted when unsealing. */
  algorithm: Algorithm | readonly [Algorithm, ...Algorithm[]]
  /**
   * The lifetime of a ticket in milliseconds. With 0, a ticket never expires.
   * @default 0
   */
  ttl?: number | undefined
  /** Context that every ticket of this sealer is bound to. It is authenticated, and it is not stored in the ticket. */
  aad?: Aad | undefined
  /**
   * How long past its expiration a ticket is still accepted, in milliseconds.
   * @default 60_000
   */
  clockTolerance?: number | undefined
  /**
   * Turns a value into the bytes that are sealed, and back.
   * @default json
   */
  codec?: Codec | undefined
  /**
   * The clock, in milliseconds since the Unix epoch.
   * @default Date.now
   */
  now?: (() => number) | undefined
}

/** What one call to `seal` can set. */
export interface SealOptions {
  /** The lifetime of this ticket, in place of the sealer's. */
  ttl?: number | undefined
  /** Context for this ticket, which follows the sealer's. */
  aad?: Aad | undefined
}

/** What one call to `unseal` can set. */
export interface UnsealOptions {
  /** The context that this ticket was sealed with, which follows the sealer's. */
  aad?: Aad | undefined
}

/** Seals values into tickets and unseals them, with the keys and the settings it was created with. */
export interface Sealer {
  /** Seals a value with the first key and the first algorithm. */
  seal(value: unknown, options?: SealOptions): Promise<string>
  /** Unseals a ticket with the key and the algorithm that it names. Rejects with an {@link IronError}. */
  unseal(ticket: string, options?: UnsealOptions): Promise<unknown>
  /** Whether a ticket was sealed with anything but the first key and the first algorithm, and is due for a new one. */
  needsReseal(ticket: string): boolean
}

// Fe26.3*<key id>*<algorithm code>*<expiration>*<nonce>*<body>
const TICKET = /^Fe26\.3\*[\w-]{0,32}\*[^*]*\*(?:[1-9]\d{0,15})?\*[\w-]{32}\*[\w-]+$/

type Fields = [prefix: string, keyId: string, code: string, expiration: string, nonce: string, body: string]

const NONCE_LENGTH = 24

/**
 * Creates a sealer. The first key and the first algorithm seal, and a ticket is unsealed with the key and the
 * algorithm that it names, which is how keys and algorithms are rotated.
 *
 * Rejects with an {@link IronError}: `OPTIONS` for a key or an option that is invalid, and `UNSUPPORTED` when this
 * runtime cannot run a KDF or an algorithm, which is found out here by running each of them once.
 */
export async function createSealer(keys: Key | readonly [Key, ...Key[]], options: SealerOptions): Promise<Sealer> {
  const suites = [options.algorithm].flat().map(resolveSuite)
  const [sealingSuite] = suites
  if (!sealingSuite) throw new IronError('OPTIONS', 'At least one algorithm is required')

  const ttl = duration(options.ttl ?? 0, 'ttl')
  const clockTolerance = duration(options.clockTolerance ?? 60_000, 'clockTolerance')
  const aad = toParts(options.aad)
  const { codec = json, now = Date.now } = options

  const masterKeys = await importKeys(keys)
  const [sealingKey] = masterKeys
  if (!sealingKey) throw new IronError('OPTIONS', 'At least one key is required')

  await selfTest(masterKeys, suites)

  return {
    async seal(value, call = {}) {
      const lifetime = duration(call.ttl ?? ttl, 'ttl')
      const parts = [...aad, ...toParts(call.aad)]
      const payload = encodePayload(codec, value)

      let expiration = ''
      if (lifetime > 0) {
        const time = now() + lifetime
        if (!Number.isSafeInteger(time)) throw new IronError('OPTIONS', 'now() + ttl is not a time in milliseconds')
        expiration = String(time)
      }
      const nonce = encodeBase64url(crypto.getRandomValues(new Uint8Array(NONCE_LENGTH)))
      const header = `Fe26.3*${sealingKey.id}*${sealingSuite.code}*${expiration}*${nonce}`

      const body = await encrypt(sealingKey, sealingSuite, header, payload, parts)
      return `${header}*${encodeBase64url(body)}`
    },

    async unseal(ticket, call = {}) {
      const parts = [...aad, ...toParts(call.aad)]

      if (!TICKET.test(ticket)) throw new IronError('MALFORMED', 'This is not an Fe26.3 ticket')
      const [, keyId, code, expiration, , body] = ticket.split('*') as Fields
      const header = ticket.slice(0, ticket.lastIndexOf('*'))

      const suite = suites.find((candidate) => candidate.code === code)
      if (!suite) throw new IronError('ALGORITHM', 'The ticket names an algorithm that is not accepted')
      const key = masterKeys.find((candidate) => candidate.id === keyId)
      if (!key) throw new IronError('UNKNOWN_KEY', 'The ticket names a key that is not listed')

      let payload: Bytes
      try {
        payload = await decrypt(key, suite, header, decodeBase64url(body), parts)
      } catch {
        throw new IronError('INTEGRITY', 'The ticket failed authentication')
      }

      // Written so that a clock that does not return a number expires the ticket.
      if (expiration !== '' && !(Number(expiration) > now() - clockTolerance)) {
        throw new IronError('EXPIRED', 'The ticket has expired')
      }

      try {
        return await codec.decode(payload)
      } catch (cause) {
        throw new IronError('DECODE', 'The codec could not decode the payload', { cause })
      }
    },

    needsReseal(ticket) {
      return !ticket.startsWith(`Fe26.3*${sealingKey.id}*${sealingSuite.code}*`)
    },
  }
}

async function encrypt(key: MasterKey, suite: Suite, header: string, payload: Bytes, parts: Bytes[]): Promise<Bytes> {
  const keyMaterial = await deriveKeyMaterial(key, header, suite.keyMaterialLength)
  return await suite.encrypt(keyMaterial, payload, associatedData(header, parts)).finally(() => keyMaterial.fill(0))
}

async function decrypt(key: MasterKey, suite: Suite, header: string, body: Bytes, parts: Bytes[]): Promise<Bytes> {
  const keyMaterial = await deriveKeyMaterial(key, header, suite.keyMaterialLength)
  return await suite.decrypt(keyMaterial, body, associatedData(header, parts)).finally(() => keyMaterial.fill(0))
}

/**
 * The header, a zero byte, and each `aad` part behind its length as a 32-bit integer. The lengths keep
 * `['a', 'bc']` and `['ab', 'c']` apart.
 */
function associatedData(header: string, parts: Bytes[]): Bytes {
  const chunks: (Uint8Array | ArrayBuffer)[] = [encodeUtf8(header), new Uint8Array(1)]
  for (const part of parts) {
    const length = new DataView(new ArrayBuffer(4))
    length.setUint32(0, part.length)
    chunks.push(length.buffer, part)
  }
  return concatUint8Arrays(chunks)
}

/** Runs every algorithm once with every key, so that one this runtime lacks fails now and not on a ticket. */
async function selfTest(keys: MasterKey[], suites: Suite[]): Promise<void> {
  for (const key of keys) {
    for (const suite of suites) {
      try {
        const body = await encrypt(key, suite, 'Fe26.3', new Uint8Array(), [])
        await decrypt(key, suite, 'Fe26.3', body, [])
      } catch (cause) {
        const message = `This runtime cannot run ${suite.algorithm} with the key "${key.id}"`
        throw new IronError('UNSUPPORTED', message, { cause })
      }
    }
  }
}

function encodePayload(codec: Codec, value: unknown): Bytes {
  try {
    const payload = codec.encode(value)
    if (!(payload instanceof Uint8Array)) throw new TypeError('The codec did not return a Uint8Array')
    return new Uint8Array(payload)
  } catch (cause) {
    throw new IronError('ENCODE', 'The codec could not encode the value', { cause })
  }
}

function toParts(aad: Aad | undefined): Bytes[] {
  const parts = aad === undefined ? [] : [aad].flat().map((part) => toBytes(part, 'aad'))
  if (parts.some((part) => part.length >= 2 ** 32)) {
    throw new IronError('OPTIONS', 'An aad part must be shorter than 2^32 bytes')
  }
  return parts
}

function duration(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new IronError('OPTIONS', `${name} must be a non-negative integer of milliseconds`)
  }
  return value
}
