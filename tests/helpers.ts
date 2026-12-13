import { assertEquals, assertRejects } from '@std/assert'
import {
  type Aead,
  type Algorithm,
  type Cipher,
  type Codec,
  createSealer,
  IronError,
  type IronErrorCode,
  type Key,
  type Mac,
  type Sealer,
  type SealerOptions,
} from 'iron-webcrypto'

export type ArgErrorSpec = [kind: typeof TypeError | typeof RangeError, message: string]

export const NOW = 1_800_000_000_000
export const KEY: Key = { secret: 'a secret that only the tests know', kdf: 'hkdf-sha256' }
export const SAMPLE_VALUE = { user: 42, roles: ['admin', 'ünïcödé'], nested: { ok: true, nothing: null } }
export const DEFAULT_ALG = { algorithm: 'aes-256-gcm' } as const
export const PASSWORD = 'some_not_random_password_that_is_also_long_enough'

export const PBKDF2 = { name: 'pbkdf2-sha256', salt: 'a public salt', iterations: 2, ticketKdf: 'hkdf-sha256' } as const
export const ARGON2 = {
  name: 'argon2id',
  salt: 'a public salt',
  memory: 8,
  passes: 1,
  parallelism: 1,
  ticketKdf: 'hkdf-sha256',
} as const

export const HASHES = ['sha1', 'sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512'] as const

/** Payload sizes spanning AES block boundaries (16B) and base64 3-byte group boundaries. */
export const SMALL_SIZES = [0, 1, 2, 3, 4, 15, 16, 17, 31, 32, 33, 47, 48, 49]

/** Payload sizes spanning 32 KiB / 64 KiB chunk boundaries and > 1 MiB. */
export const LARGE_SIZES = [32_767, 32_768, 32_769, 65_535, 65_536, 65_537, 1_048_577]

const AEAD_CODES: Record<Aead, string> = {
  'aes-128-gcm': 'A128GCM',
  'aes-192-gcm': 'A192GCM',
  'aes-256-gcm': 'A256GCM',
  'aes-128-ocb': 'A128OCB',
  'aes-192-ocb': 'A192OCB',
  'aes-256-ocb': 'A256OCB',
  'chacha20-poly1305': 'C20P',
}

const CIPHER_CODES: Record<Cipher, string> = {
  'aes-128-ctr': 'A128CTR',
  'aes-192-ctr': 'A192CTR',
  'aes-256-ctr': 'A256CTR',
  'aes-128-cbc': 'A128CBC',
  'aes-192-cbc': 'A192CBC',
  'aes-256-cbc': 'A256CBC',
}

const MAC_CODES: Record<Mac, string> = {
  'hmac-sha1': 'HS1',
  'hmac-sha256': 'HS256',
  'hmac-sha384': 'HS384',
  'hmac-sha512': 'HS512',
  'hmac-sha3-256': 'HS3-256',
  'hmac-sha3-384': 'HS3-384',
  'hmac-sha3-512': 'HS3-512',
  'kmac128': 'K128',
  'kmac256': 'K256',
}

/** Expected ticket header code for every supported Fe26.3 algorithm. */
export const ALGORITHM_CODES: Record<Algorithm, string> = {
  ...AEAD_CODES,
  ...Object.fromEntries(
    Object.entries(CIPHER_CODES).flatMap(([cipher, cipherCode]) =>
      Object.entries(MAC_CODES).map(([mac, macCode]) => [`${cipher}+${mac}`, `${cipherCode}.${macCode}`])
    ),
  ),
} as Record<Algorithm, string>

export const ALGORITHMS = Object.keys(ALGORITHM_CODES) as Algorithm[]
export const AEAD_ALGORITHMS = Object.keys(AEAD_CODES) as Aead[]

/** Pass-through byte codec for testing raw binary payloads. */
export const bytesCodec: Codec = {
  encode: (value) => value as Uint8Array,
  decode: (payload) => payload,
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const encoder = new TextEncoder()
const capabilityCache = new Map<string, Promise<boolean>>()

/** Asserts that `promise` rejects with an `IronError` matching `code` (and optional exact `message`). */
export async function assertIronError(
  promise: Promise<unknown>,
  code: IronErrorCode,
  message?: string,
): Promise<IronError> {
  const err = await assertRejects(() => promise, IronError)
  assertEquals(err.code, code)
  if (message !== undefined) assertEquals(err.message, message)
  return err
}

/** Asserts that `promise` rejects with the exact `TypeError`/`RangeError` class and message. */
export async function assertArgError(promise: Promise<unknown>, [kind, message]: ArgErrorSpec): Promise<Error> {
  const err = await assertRejects(() => promise, Error)
  assertEquals([err.constructor.name, err.message], [kind.name, message])
  return err
}

export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(text)
}

/** Generates deterministic non-repeating-period bytes (`i % 251`) to catch truncation or shifts. */
export function countingBytes(length: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, (_, i) => i % 251)
}

/** Replaces the first character of `text` with a different base64url character. */
export function flipFirstChar(text: string): string {
  return `${text[0] === 'A' ? 'B' : 'A'}${text.slice(1)}`
}

/** Replaces a single `*`-delimited field of a ticket. */
export function replaceField(ticket: string, index: number, replace: (field: string) => string): string {
  return ticket.split('*').map((field, i) => (i === index ? replace(field) : field)).join('*')
}

/** Toggles the lowest bit of the last base64url char (creates a non-canonical spelling when `length % 4 !== 0`). */
export function nonCanonicalBase64url(field: string): string {
  return field.slice(0, -1) + B64_ALPHABET[B64_ALPHABET.indexOf(field.at(-1)!) ^ 1]
}

/** Recursively replaces `{ hex: string }` placeholders in JSON fixtures with `Uint8Array` instances. */
export function reviveHex<T>(value: unknown): T {
  if (typeof value !== 'object' || value === null) return value as T
  if (Array.isArray(value)) return value.map((item) => reviveHex(item)) as T
  const entries = Object.entries(value)
  if (entries.length === 1 && entries[0]?.[0] === 'hex') {
    const hex = entries[0][1] as string
    return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16)) as T
  }
  return Object.fromEntries(entries.map(([k, v]) => [k, reviveHex(v)])) as T
}

/**
 * Runs `fn` with a sealer if this runtime natively supports all configured primitives;
 * otherwise verifies `createSealer` rejects with `IronError('UNSUPPORTED')`.
 */
export async function withSealer(
  keys: Key | readonly [Key, ...Key[]],
  options: SealerOptions,
  fn: (sealer: Sealer) => Promise<void>,
): Promise<void> {
  if (await runtimeSupports(keys, options.algorithm)) {
    return await fn(await createSealer(keys, options))
  }
  await assertIronError(createSealer(keys, options), 'UNSUPPORTED')
}

async function runtimeSupports(
  keys: Key | readonly Key[],
  algorithms: Algorithm | readonly Algorithm[],
): Promise<boolean> {
  const primitives = [algorithms].flat().flatMap((alg) => alg.split('+'))
  for (const { kdf } of [keys].flat()) {
    primitives.push(...(typeof kdf === 'string' ? [kdf] : [kdf.name, kdf.ticketKdf]))
  }
  const results = await Promise.all(primitives.map(probePrimitive))
  return !results.includes(false)
}

function probePrimitive(name: string): Promise<boolean> {
  let cached = capabilityCache.get(name)
  if (!cached) {
    cached = runPrimitive(name).then(() => true, () => false)
    capabilityCache.set(name, cached)
  }
  return cached
}

async function runPrimitive(name: string): Promise<unknown> {
  const { subtle } = crypto
  const zeros = (n: number) => new Uint8Array(n)
  const hash = name.slice(name.indexOf('-') + 1).replace(/^sha(?!3-)/, 'SHA-').toUpperCase()
  const importAny = (alg: AlgorithmIdentifier | HmacImportParams, len: number, usage: KeyUsage) =>
    subtle.importKey('raw', zeros(len), alg, false, [usage])
      .catch(() => subtle.importKey('raw-secret', zeros(len), alg, false, [usage]))

  const aes = /^aes-(\d+)-(gcm|ocb|ctr|cbc)$/.exec(name)
  if (aes || name === 'chacha20-poly1305') {
    const alg = aes ? `AES-${aes[2]!.toUpperCase()}` : 'ChaCha20-Poly1305'
    const key = await importAny(alg, aes ? Number(aes[1]) / 8 : 32, 'encrypt')
    const params = alg === 'AES-CTR'
      ? { name: alg, counter: zeros(16), length: 128 }
      : { name: alg, iv: zeros(alg === 'AES-CBC' ? 16 : 12) }
    return await subtle.encrypt(params, key, zeros(1))
  }
  if (name.startsWith('hmac-')) {
    return await subtle.sign('HMAC', await importAny({ name: 'HMAC', hash }, 32, 'sign'), zeros(1))
  }
  if (name.startsWith('kmac')) {
    const alg = { name: name.toUpperCase(), outputLength: 256 }
    return await subtle.sign(alg, await importAny(alg, 32, 'sign'), zeros(1))
  }
  if (name.startsWith('hkdf-')) {
    return await subtle.deriveBits(
      { name: 'HKDF', hash, salt: zeros(0), info: zeros(0) },
      await importAny('HKDF', 32, 'deriveBits'),
      256,
    )
  }
  if (name.startsWith('pbkdf2-')) {
    return await subtle.deriveBits(
      { name: 'PBKDF2', hash, salt: zeros(8), iterations: 1 },
      await importAny('PBKDF2', 32, 'deriveBits'),
      256,
    )
  }
  const alg = name.replace('argon', 'Argon')
  const params = { name: alg, nonce: zeros(8), memory: 8, passes: 1, parallelism: 1 }
  return await subtle.deriveBits(params, await importAny(alg, 32, 'deriveBits'), 256)
}
