import { type Hash, HASHES, importRawKey } from './algorithms.ts'
import type { Bytes } from './encoding.ts'
import { IronError } from './errors.ts'
import { assertRangeInt, formatValue, isObject, MAX_UINT32, nameError, toBytes, toList } from './validate.ts'

/**
 * Per-ticket HKDF algorithm used directly with high-entropy secrets or as `ticketKdf` after passphrase stretching.
 *
 * `'hkdf-sha256'` is the recommended choice. HKDF does not stretch low-entropy passphrases; use {@link Pbkdf2Options}
 * or {@link Argon2Options} for human-chosen secrets.
 */
export type KeyKdf = `hkdf-${Hash}`

/**
 * PBKDF2 configuration for stretching a human-chosen passphrase once during `createSealer`.
 *
 * Cache the sealer across requests rather than recreating it; changing any parameter changes the derived master key
 * and requires a key rotation with a new `id`.
 */
export interface Pbkdf2Options {
  /** PBKDF2-HMAC hash variant. */
  name: `pbkdf2-${Hash}`
  /** Non-empty public salt (at least 16 random bytes recommended). Strings are UTF-8 encoded. */
  salt: string | Uint8Array
  /**
   * Iteration count (`1` to `2^32 - 1`). OWASP recommends at least `600_000` for `pbkdf2-sha256` (note: Cloudflare
   * Workers caps PBKDF2 at `100_000` and rejects higher counts with `UNSUPPORTED`).
   */
  iterations: number
  /** HKDF used to derive per-ticket key material from the stretched master key. */
  ticketKdf: KeyKdf
}

/**
 * Argon2 configuration for stretching a human-chosen passphrase once during `createSealer`.
 *
 * Cache the sealer across requests rather than recreating it; changing any parameter changes the derived master key
 * and requires a key rotation with a new `id`.
 */
export interface Argon2Options {
  /** Argon2 variant. RFC 9106 recommends `'argon2id'`. */
  name: 'argon2d' | 'argon2i' | 'argon2id'
  /** Public salt of at least 8 bytes (16 random bytes recommended). Strings are UTF-8 encoded. */
  salt: string | Uint8Array
  /** Memory cost in kibibytes (`8 * parallelism` to `2^32 - 1`, e.g. `65_536` for 64 MiB). */
  memory: number
  /** Number of passes over memory (`1` to `2^32 - 1`). */
  passes: number
  /** Degree of parallelism / lanes (`1` to `2^24 - 1`). */
  parallelism: number
  /** HKDF used to derive per-ticket key material from the stretched master key. */
  ticketKdf: KeyKdf
}

/**
 * Key material and KDF configuration passed to `createSealer`.
 *
 * Tickets carry only the public `id`; both sealer and unsealer must share the exact `secret` and `kdf`.
 */
export interface Key {
  /**
   * Optional public identifier (`0` to `32` characters of `[A-Za-z0-9_-]`, case-sensitive) embedded in tickets.
   * At most one key in a sealer may omit `id`.
   */
  id?: string | undefined
  /**
   * Secret key of at least 32 bytes (UTF-8 encoded if a well-formed string, never decoded from hex/base64 or
   * normalized), or a matching `CryptoKey` with `deriveBits` usage. Byte arrays are copied and cleared after import;
   * `CryptoKey` byte length is not exposed by WebCrypto and is not checked.
   */
  secret: string | Uint8Array | CryptoKey
  /** HKDF name for random secrets, or PBKDF2/Argon2 options for passphrases. */
  kdf: KeyKdf | Pbkdf2Options | Argon2Options
}

/** Resolved master key ready to derive per-ticket key material via HKDF. */
export interface MasterKey {
  readonly id: string
  readonly cryptoKey: CryptoKey
  /** WebCrypto hash name for per-ticket HKDF. */
  readonly hash: string
}

interface Argon2Params {
  readonly name: string
  readonly nonce: Bytes
  readonly memory: number
  readonly passes: number
  readonly parallelism: number
}

interface ParsedKdf {
  readonly kdfName: string
  readonly ticketKdf: string
  readonly passphraseKdf: Pbkdf2Params | Argon2Params | undefined
  readonly hash: string
}

interface ParsedKey extends ParsedKdf {
  readonly id: string
  readonly secret: CryptoKey | Bytes
}

const ARGON2_NAMES: Record<Argon2Options['name'], string> = {
  argon2d: 'Argon2d',
  argon2i: 'Argon2i',
  argon2id: 'Argon2id',
}

export const NONCE_BYTES = 24

const KEY_ID_RE = /^[A-Za-z0-9_-]{0,32}$/
const MASTER_KEY_BYTES = 32
const MIN_SECRET_BYTES = 32
const MIN_ARGON2_SALT_BYTES = 8
const MAX_ARGON2_PARALLELISM = 0xff_ffff

/** Validates all keys synchronously before running any KDF, then derives master keys sequentially. */
export async function importKeys(keys: Key | readonly Key[]): Promise<MasterKey[]> {
  const parsedKeys: ParsedKey[] = []
  try {
    for (const key of toList(keys)) parsedKeys.push(parseKey(key))
    if (parsedKeys.length === 0) throw new RangeError('keys must not be empty')

    const seenIds = new Set<string>()
    for (const { id } of parsedKeys) {
      if (seenIds.has(id)) {
        throw new RangeError(id ? `key.id ${formatValue(id)} is duplicated` : 'only one key may omit id')
      }
      seenIds.add(id)
    }

    // Derive sequentially so multiple Argon2 keys do not spike peak memory simultaneously.
    const masterKeys: MasterKey[] = []
    for (const key of parsedKeys) masterKeys.push(await deriveMasterKey(key))
    return masterKeys
  } finally {
    for (const { secret } of parsedKeys) {
      if (secret instanceof Uint8Array) secret.fill(0)
    }
  }
}

/**
 * Derives per-ticket key material using HKDF (RFC 5869) with the 24-byte ticket `nonce` as salt and
 * `SHA-256(associatedData)` as `info` (bounded to 32 bytes because OpenSSL/Node/Bun cap HKDF `info` at 1,024 bytes).
 */
export async function deriveKeyMaterial(
  key: MasterKey,
  nonce: Bytes,
  associatedData: Bytes,
  length: number,
): Promise<Bytes> {
  const info = await crypto.subtle.digest('SHA-256', associatedData)
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: key.hash, salt: nonce, info },
    key.cryptoKey,
    length * 8,
  )
  return new Uint8Array(bits)
}

function parseKey(key: unknown): ParsedKey {
  if (!isObject(key)) throw new TypeError('key must be an object')
  const { id = '', secret, kdf } = key
  if (typeof id !== 'string' || !KEY_ID_RE.test(id)) {
    throw nameError(id, 'key.id must be 0 to 32 characters of [A-Za-z0-9_-]')
  }
  const parsedKdf = parseKdf(kdf)

  const cryptoKey = readCryptoKey(secret)
  if (cryptoKey) {
    const expectedAlgorithm = parsedKdf.passphraseKdf?.name ?? 'HKDF'
    if (cryptoKey.name !== expectedAlgorithm || !cryptoKey.usages.includes('deriveBits')) {
      throw new RangeError('key.secret CryptoKey must match the key KDF and allow deriveBits')
    }
    return { id, secret: secret as CryptoKey, ...parsedKdf }
  }

  const bytes = toBytes(secret, 'key.secret', 'a string, Uint8Array, or CryptoKey')
  if (bytes.length < MIN_SECRET_BYTES) {
    bytes.fill(0)
    throw new RangeError(`key.secret must be at least ${MIN_SECRET_BYTES} bytes`)
  }
  return { id, secret: bytes, ...parsedKdf }
}

/** Reads `algorithm` and `usages` through `CryptoKey.prototype` getters, which only real `CryptoKey` objects pass. */
function readCryptoKey(value: unknown): { name: unknown; usages: unknown[] } | undefined {
  if (!(value instanceof CryptoKey)) return undefined
  try {
    const read = (name: 'algorithm' | 'usages') =>
      Object.getOwnPropertyDescriptor(CryptoKey.prototype, name)!.get!.call(value)
    const algorithm = read('algorithm')
    const usages = read('usages')
    // Node.js 22 returns undefined instead of throwing for an object that is not a CryptoKey.
    return isObject(algorithm) && Array.isArray(usages) ? { name: algorithm.name, usages } : undefined
  } catch {
    return undefined
  }
}

function parseKdf(kdf: unknown): ParsedKdf {
  if (!isObject(kdf)) {
    const hash = resolvePrefixedHash(kdf, 'hkdf-')
    if (!hash) throw nameError(kdf, 'key.kdf must be an HKDF name or PBKDF2/Argon2 options')
    return { kdfName: kdf as string, ticketKdf: kdf as string, passphraseKdf: undefined, hash }
  }

  const { name, ticketKdf } = kdf
  const passphraseKdf = parsePassphraseKdf(name, kdf)
  const hash = resolvePrefixedHash(ticketKdf, 'hkdf-')
  if (!hash) throw nameError(ticketKdf, 'kdf.ticketKdf must be an HKDF name')
  return { kdfName: name as string, ticketKdf: ticketKdf as string, passphraseKdf, hash }
}

function parsePassphraseKdf(name: unknown, settings: Record<string, unknown>): Pbkdf2Params | Argon2Params {
  if (typeof name === 'string' && Object.hasOwn(ARGON2_NAMES, name)) {
    const { salt, memory, passes, parallelism } = settings
    const nonce = toBytes(salt, 'kdf.salt')
    if (nonce.length < MIN_ARGON2_SALT_BYTES) {
      throw new RangeError(`kdf.salt must be at least ${MIN_ARGON2_SALT_BYTES} bytes for Argon2`)
    }
    assertRangeInt(parallelism, 1, MAX_ARGON2_PARALLELISM, 'kdf.parallelism')
    assertRangeInt(memory, 8 * parallelism, MAX_UINT32, 'kdf.memory')
    assertRangeInt(passes, 1, MAX_UINT32, 'kdf.passes')
    return { name: ARGON2_NAMES[name as Argon2Options['name']], nonce, memory, passes, parallelism }
  }

  const hash = resolvePrefixedHash(name, 'pbkdf2-')
  if (!hash) throw nameError(name, 'kdf.name must be a PBKDF2 or Argon2 algorithm name')
  const { salt, iterations } = settings
  const saltBytes = toBytes(salt, 'kdf.salt')
  if (saltBytes.length === 0) throw new RangeError('kdf.salt must not be empty')
  assertRangeInt(iterations, 1, MAX_UINT32, 'kdf.iterations')
  return { name: 'PBKDF2', hash, salt: saltBytes, iterations }
}

function resolvePrefixedHash(value: unknown, prefix: string): string | undefined {
  if (typeof value !== 'string' || !value.startsWith(prefix)) return undefined
  const hash = value.slice(prefix.length)
  return Object.hasOwn(HASHES, hash) ? HASHES[hash as Hash] : undefined
}

async function deriveMasterKey(key: ParsedKey): Promise<MasterKey> {
  const { id, secret, kdfName, ticketKdf, passphraseKdf, hash } = key
  let target = passphraseKdf ? `${kdfName} with the given parameters` : kdfName
  try {
    let cryptoKey = secret instanceof Uint8Array ? await importAndClear(passphraseKdf?.name ?? 'HKDF', secret) : secret
    if (passphraseKdf) {
      const derived = await crypto.subtle.deriveBits(passphraseKdf, cryptoKey, MASTER_KEY_BYTES * 8)
      cryptoKey = await importAndClear('HKDF', new Uint8Array(derived))
    }

    target = ticketKdf
    const masterKey: MasterKey = { id, cryptoKey, hash }
    // Probe HKDF now because importKey('HKDF') does not validate the hash algorithm.
    const probe = await deriveKeyMaterial(masterKey, new Uint8Array(NONCE_BYTES), new Uint8Array(), MASTER_KEY_BYTES)
    probe.fill(0)
    return masterKey
  } catch (cause) {
    throw new IronError('UNSUPPORTED', `Runtime does not support ${target}`, { cause })
  }
}

async function importAndClear(algorithm: string, bytes: Bytes): Promise<CryptoKey> {
  try {
    return await importRawKey(algorithm, bytes, 'deriveBits')
  } finally {
    bytes.fill(0)
  }
}
