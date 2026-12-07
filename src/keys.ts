import { type Hash, importKey } from './algorithms.ts'
import { type Bytes, encodeUtf8, toBytes } from './encoding.ts'
import { IronError } from './errors.ts'

/** A KDF for a secret that is already high-entropy, such as a random key. It does no stretching. */
export type KeyKdf = `hkdf-${Hash}`

/** The settings of PBKDF2. None has a default. */
export interface Pbkdf2Options {
  name: `pbkdf2-${Hash}`
  /** Public, and the same wherever this password is used. */
  salt: string | Uint8Array
  iterations: number
  /** The KDF that derives each ticket's keys from the stretched password. */
  ticketKdf: KeyKdf
}

/** The settings of Argon2. None has a default. */
export interface Argon2Options {
  name: 'argon2d' | 'argon2i' | 'argon2id'
  /** Public, and the same wherever this password is used. */
  salt: string | Uint8Array
  /** In kibibytes. */
  memory: number
  passes: number
  parallelism: number
  /** The KDF that derives each ticket's keys from the stretched password. */
  ticketKdf: KeyKdf
}

/** A secret, and how the master key is derived from it. */
export interface Key {
  /**
   * Written into every ticket that this key seals: up to 32 characters of `A-Z a-z 0-9 _ -`. In a list of keys, every
   * id is different and at most one key goes without.
   */
  id?: string | undefined
  /** Text, taken as UTF-8, or bytes, or a `CryptoKey` of this key's KDF that allows `deriveBits`. */
  secret: string | Uint8Array | CryptoKey
  /** The name of an HKDF for a high-entropy secret, or the settings of a password KDF. */
  kdf: KeyKdf | Pbkdf2Options | Argon2Options
}

/** A key ready for use: its master key as an HKDF key, and the hash that derives each ticket's key material. */
export interface MasterKey {
  /** Empty for the key without an id. */
  id: string
  cryptoKey: CryptoKey
  hash: string
}

interface Argon2Params {
  name: string
  nonce: Bytes
  memory: number
  passes: number
  parallelism: number
}

const HASHES: Record<Hash, string> = {
  'sha1': 'SHA-1',
  'sha256': 'SHA-256',
  'sha384': 'SHA-384',
  'sha512': 'SHA-512',
  'sha3-256': 'SHA3-256',
  'sha3-384': 'SHA3-384',
  'sha3-512': 'SHA3-512',
}

const ARGON2 = { argon2d: 'Argon2d', argon2i: 'Argon2i', argon2id: 'Argon2id' }

const KEY_ID = /^[\w-]{0,32}$/

const MASTER_KEY_LENGTH = 32

export async function importKeys(keys: Key | readonly Key[]): Promise<MasterKey[]> {
  const masterKeys: MasterKey[] = []
  // One at a time, because a password KDF can hold a lot of memory while it runs.
  for (const key of [keys].flat()) masterKeys.push(await importMasterKey(key))

  const ids = masterKeys.map((key) => key.id)
  if (new Set(ids).size !== ids.length) {
    throw new IronError('OPTIONS', 'Every key needs an id of its own, and only one key may go without')
  }
  return masterKeys
}

/**
 * The key material of one ticket: HKDF with an empty salt and the ticket's header as `info`, so that it depends on
 * every field of the header. https://www.rfc-editor.org/rfc/rfc5869
 */
export async function deriveKeyMaterial(key: MasterKey, header: string, length: number): Promise<Bytes> {
  const params = { name: 'HKDF', hash: key.hash, salt: new Uint8Array(), info: encodeUtf8(header) }
  return new Uint8Array(await crypto.subtle.deriveBits(params, key.cryptoKey, length * 8))
}

async function importMasterKey(key: Key): Promise<MasterKey> {
  const { id = '', kdf } = key
  if (typeof id !== 'string' || !KEY_ID.test(id)) {
    throw new IronError('OPTIONS', 'A key id must be at most 32 characters of A-Z a-z 0-9 _ -')
  }
  const passwordKdf = typeof kdf === 'object' ? passwordKdfParams(kdf) : undefined
  const hash = hashOf(typeof kdf === 'object' ? kdf.ticketKdf : kdf, 'hkdf')
  const secret = key.secret instanceof CryptoKey ? key.secret : nonEmptyBytes(key.secret, 'secret')

  try {
    return { id, cryptoKey: await deriveMasterKey(secret, passwordKdf), hash }
  } catch (cause) {
    throw new IronError('UNSUPPORTED', `This runtime cannot run the KDF of the key "${id}" with these settings`, {
      cause,
    })
  }
}

/** Without a password KDF the secret is the master key. With one, the master key is 32 bytes stretched from it. */
async function deriveMasterKey(
  secret: CryptoKey | Bytes,
  passwordKdf?: Pbkdf2Params | Argon2Params,
): Promise<CryptoKey> {
  const base = secret instanceof CryptoKey ? secret : await importAndErase(passwordKdf?.name ?? 'HKDF', secret)
  if (!passwordKdf) return base
  const stretched = await crypto.subtle.deriveBits(passwordKdf, base, MASTER_KEY_LENGTH * 8)
  return await importAndErase('HKDF', new Uint8Array(stretched))
}

function importAndErase(algorithm: string, bytes: Bytes): Promise<CryptoKey> {
  return importKey(algorithm, bytes, 'deriveBits').finally(() => bytes.fill(0))
}

function passwordKdfParams(kdf: Pbkdf2Options | Argon2Options): Pbkdf2Params | Argon2Params {
  const salt = nonEmptyBytes(kdf.salt, 'salt')
  switch (kdf.name) {
    case 'argon2d':
    case 'argon2i':
    case 'argon2id':
      return {
        name: ARGON2[kdf.name],
        nonce: salt,
        memory: positiveInteger(kdf.memory, 'memory'),
        passes: positiveInteger(kdf.passes, 'passes'),
        parallelism: positiveInteger(kdf.parallelism, 'parallelism'),
      }
    default:
      return {
        name: 'PBKDF2',
        hash: hashOf(kdf.name, 'pbkdf2'),
        salt,
        iterations: positiveInteger(kdf.iterations, 'iterations'),
      }
  }
}

function hashOf(kdf: string, family: 'hkdf' | 'pbkdf2'): string {
  for (const [hash, name] of Object.entries(HASHES)) {
    if (kdf === `${family}-${hash}`) return name
  }
  throw new IronError('OPTIONS', `Unknown ${family.toUpperCase()} name: ${kdf}`)
}

function nonEmptyBytes(value: string | Uint8Array, name: string): Bytes {
  const bytes = toBytes(value, name)
  if (bytes.length === 0) throw new IronError('OPTIONS', `${name} must not be empty`)
  return bytes
}

function positiveInteger(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new IronError('OPTIONS', `${name} must be a positive integer`)
  return value
}
