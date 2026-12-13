import { type Hash, HASHES, importRawKey } from './algorithms.ts'
import type { Bytes } from './encoding.ts'
import { IronError } from './errors.ts'
import { argError, asList, formatValue, isObject, requirePosInt, toBytes } from './validate.ts'

/** HKDF identifier for secrets that already have high entropy (no password stretching). */
export type KeyKdf = `hkdf-${Hash}`

/** PBKDF2 stretching settings (all fields required). */
export interface Pbkdf2Options {
  name: `pbkdf2-${Hash}`
  /** Public salt bound to this password. */
  salt: string | Uint8Array
  iterations: number
  /** HKDF used to derive per-ticket keys from the stretched master key. */
  ticketKdf: KeyKdf
}

/** Argon2 stretching settings (all fields required). */
export interface Argon2Options {
  name: 'argon2d' | 'argon2i' | 'argon2id'
  /** Public salt bound to this password. */
  salt: string | Uint8Array
  /** Memory cost in kibibytes. */
  memory: number
  passes: number
  parallelism: number
  /** HKDF used to derive per-ticket keys from the stretched master key. */
  ticketKdf: KeyKdf
}

/** Caller key definition pairing a secret with its key derivation configuration. */
export interface Key {
  /** Optional identifier written into sealed tickets (`A-Z a-z 0-9 _ -`, max 32 chars). Unique per sealer. */
  id?: string | undefined
  /** High-entropy or password secret (UTF-8 string or bytes of >= 32 bytes), or a matching `CryptoKey`. */
  secret: string | Uint8Array | CryptoKey
  /** Direct HKDF for high-entropy secrets, or password-KDF settings. */
  kdf: KeyKdf | Pbkdf2Options | Argon2Options
}

/** Imported master key ready to derive per-ticket key material via HKDF. */
export interface MasterKey {
  /** Key identifier, or `''` when omitted. */
  readonly id: string
  readonly cryptoKey: CryptoKey
  readonly hash: string
}

interface Argon2Params {
  name: string
  nonce: Bytes
  memory: number
  passes: number
  parallelism: number
}

interface ParsedKey {
  readonly id: string
  readonly hash: string
  readonly secret: CryptoKey | Bytes
  readonly passwordKdf: Pbkdf2Params | Argon2Params | undefined
}

const ARGON2_NAMES: Record<Argon2Options['name'], string> = {
  argon2d: 'Argon2d',
  argon2i: 'Argon2i',
  argon2id: 'Argon2id',
}

const KEY_ID_RE = /^[\w-]{0,32}$/
const MASTER_KEY_BYTES = 32
const MIN_SECRET_BYTES = 32

/** Formats a key identifier for error messages. */
export function formatKeyName(id: string): string {
  return id ? `the key ${formatValue(id)}` : 'the key without an id'
}

/** Validates all keys upfront, then sequentially derives their master keys while zeroing secret copies. */
export async function importKeys(keys: Key | readonly Key[]): Promise<MasterKey[]> {
  const parsed: ParsedKey[] = []
  try {
    for (const key of asList(keys)) parsed.push(parseKey(key))
    if (parsed.length === 0) throw new RangeError('At least one key is required')

    const ids = new Set<string>()
    for (const { id } of parsed) {
      if (ids.has(id)) {
        throw new RangeError(
          id
            ? `Two keys have the id ${formatValue(id)}: every key needs an id of its own`
            : 'Two keys have no id: only one key may go without',
        )
      }
      ids.add(id)
    }

    // Derive sequentially so memory-hard KDFs do not spike peak memory concurrently.
    const masterKeys: MasterKey[] = []
    for (const key of parsed) masterKeys.push(await deriveMasterKey(key))
    return masterKeys
  } finally {
    for (const { secret } of parsed) {
      if (secret instanceof Uint8Array) secret.fill(0)
    }
  }
}

/**
 * Derives per-ticket key material via HKDF (RFC 5869) with an empty salt and `SHA-256(associatedData)` as `info`.
 * Hashing `associatedData` avoids the 1,024-byte HKDF `info` limit in Node and Bun.
 */
export async function deriveKeyMaterial(key: MasterKey, associatedData: Bytes, length: number): Promise<Bytes> {
  const info = await crypto.subtle.digest('SHA-256', associatedData)
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: key.hash, salt: new Uint8Array(), info },
    key.cryptoKey,
    length * 8,
  )
  return new Uint8Array(bits)
}

function parseKey(key: Key): ParsedKey {
  if (!isObject(key)) throw new TypeError('A key must be an object')
  const { id = '', kdf, secret } = key

  if (typeof id !== 'string' || !KEY_ID_RE.test(id)) {
    throw argError(
      typeof id === 'string',
      `A key id must be at most 32 characters of A-Z a-z 0-9 _ -, not ${formatValue(id)}`,
    )
  }

  let passwordKdf: Pbkdf2Params | Argon2Params | undefined
  let ticketKdf: unknown = kdf
  if (isObject(kdf)) {
    ;({ params: passwordKdf, ticketKdf } = parsePasswordKdf(kdf))
  }

  const hash = resolvePrefixedHash(ticketKdf, 'hkdf-')
  if (!hash) {
    const rule = isObject(kdf)
      ? 'kdf.ticketKdf must be the name of an HKDF'
      : 'kdf must be the name of an HKDF or the settings of a password KDF'
    throw argError(typeof ticketKdf === 'string', `${rule}, not ${formatValue(ticketKdf)}`)
  }

  if (secret instanceof CryptoKey) {
    const expectedAlg = passwordKdf?.name ?? 'HKDF'
    if (secret.algorithm.name !== expectedAlg || !secret.usages.includes('deriveBits')) {
      throw new RangeError("secret must be a CryptoKey of this key's KDF that allows deriveBits")
    }
    return { id, hash, secret, passwordKdf }
  }

  const bytes = toBytes(secret, 'secret', 'a string, a Uint8Array or a CryptoKey')
  if (bytes.length < MIN_SECRET_BYTES) {
    bytes.fill(0)
    throw new RangeError(`secret must have at least ${MIN_SECRET_BYTES} bytes`)
  }
  return { id, hash, secret: bytes, passwordKdf }
}

function parsePasswordKdf(
  kdf: Pbkdf2Options | Argon2Options,
): { params: Pbkdf2Params | Argon2Params; ticketKdf: unknown } {
  const { name, salt: rawSalt, ticketKdf } = kdf
  const salt = toBytes(rawSalt, 'salt')
  if (salt.length === 0) throw new RangeError('salt must not be empty')

  if (typeof name === 'string' && Object.hasOwn(ARGON2_NAMES, name)) {
    const { memory, passes, parallelism } = kdf as Argon2Options
    return {
      params: {
        name: ARGON2_NAMES[name as Argon2Options['name']],
        nonce: salt,
        memory: requirePosInt(memory, 'memory'),
        passes: requirePosInt(passes, 'passes'),
        parallelism: requirePosInt(parallelism, 'parallelism'),
      },
      ticketKdf,
    }
  }

  const hash = resolvePrefixedHash(name, 'pbkdf2-')
  if (!hash) {
    throw argError(
      typeof name === 'string',
      `kdf.name must be the name of a PBKDF2 or of an Argon2, not ${formatValue(name)}`,
    )
  }

  return {
    params: {
      name: 'PBKDF2',
      hash,
      salt,
      iterations: requirePosInt((kdf as Pbkdf2Options).iterations, 'iterations'),
    },
    ticketKdf,
  }
}

async function deriveMasterKey({ id, hash, secret, passwordKdf }: ParsedKey): Promise<MasterKey> {
  try {
    const base = secret instanceof CryptoKey ? secret : await importAndZero(passwordKdf?.name ?? 'HKDF', secret)
    if (!passwordKdf) return { id, cryptoKey: base, hash }
    const stretched = await crypto.subtle.deriveBits(passwordKdf, base, MASTER_KEY_BYTES * 8)
    const cryptoKey = await importAndZero('HKDF', new Uint8Array(stretched))
    return { id, cryptoKey, hash }
  } catch (cause) {
    throw new IronError('UNSUPPORTED', `This runtime cannot run the KDF of ${formatKeyName(id)} with these settings`, {
      cause,
    })
  }
}

function importAndZero(algorithm: string, bytes: Bytes): Promise<CryptoKey> {
  return importRawKey(algorithm, bytes, 'deriveBits').finally(() => bytes.fill(0))
}

function resolvePrefixedHash(value: unknown, prefix: string): string | undefined {
  if (typeof value !== 'string' || !value.startsWith(prefix)) return undefined
  const hash = value.slice(prefix.length)
  return Object.hasOwn(HASHES, hash) ? HASHES[hash as Hash] : undefined
}
