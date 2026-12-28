import assert from 'node:assert/strict'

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
export const KEY: Key = { secret: 'a-high-entropy-test-secret-32-bytes!', kdf: 'hkdf-sha256' }
export const OPTIONS = { algorithm: 'aes-256-gcm' } as const
export const SAMPLE_VALUE = { user: 42, roles: ['admin', 'ünïcödé'], nested: { ok: true, empty: null } }
export const PASSWORD = 'some_not_random_password_that_is_also_long_enough'

export const PBKDF2 = {
  name: 'pbkdf2-sha256',
  salt: 'public-test-salt',
  iterations: 2,
  ticketKdf: 'hkdf-sha256',
} as const

export const ARGON2 = {
  name: 'argon2id',
  salt: 'public-test-salt',
  memory: 8,
  passes: 1,
  parallelism: 1,
  ticketKdf: 'hkdf-sha256',
} as const

export const HASHES = ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512'] as const

/** Byte lengths around AES block boundaries (16) and base64 chunk boundaries (3). */
export const SMALL_SIZES = [0, 1, 2, 3, 4, 15, 16, 17, 31, 32, 33, 47, 48, 49]

/** Byte lengths around 32 KiB, 64 KiB, and 1 MiB. */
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
  'hmac-sha256': 'HS256',
  'hmac-sha384': 'HS384',
  'hmac-sha512': 'HS512',
  'hmac-sha3-256': 'HS3-256',
  'hmac-sha3-384': 'HS3-384',
  'hmac-sha3-512': 'HS3-512',
  'kmac128': 'K128',
  'kmac256': 'K256',
}

export const ALGORITHM_CODES: Record<Algorithm, string> = {
  ...AEAD_CODES,
  ...Object.fromEntries(
    Object.entries(CIPHER_CODES).flatMap(([cipher, cipherCode]) =>
      Object.entries(MAC_CODES).map(([mac, macCode]) => [`${cipher}+${mac}`, `${cipherCode}.${macCode}`]),
    ),
  ),
} as Record<Algorithm, string>

export const ALGORITHMS = Object.keys(ALGORITHM_CODES) as Algorithm[]
export const AEAD_ALGORITHMS = Object.keys(AEAD_CODES) as Aead[]

/** Pass-through byte codec for binary payload tests. */
export const bytesCodec: Codec = { encode: (value) => value as Uint8Array, decode: (payload) => payload }

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const encoder = new TextEncoder()
const probeCache = new Map<string, Promise<boolean>>()

export async function rejectsWith<T extends Error>(
  fn: () => Promise<unknown>,
  ctor: new (...args: never[]) => T,
  message?: string,
): Promise<T> {
  let caught: T | undefined
  await assert.rejects(
    fn,
    (error: unknown) => {
      assert.ok(error instanceof ctor, message)
      caught = error
      return true
    },
    message,
  )
  return caught!
}

export async function assertIronError(
  promise: Promise<unknown>,
  code: IronErrorCode,
  message?: string,
): Promise<IronError> {
  const error = await rejectsWith(() => promise, IronError)
  assert.equal(error.code, code)
  if (message !== undefined) assert.equal(error.message, message)
  return error
}

export async function assertArgError(promise: Promise<unknown>, [kind, message]: ArgErrorSpec): Promise<Error> {
  const error = await rejectsWith(() => promise, Error)
  assert.deepEqual([error.constructor.name, error.message], [kind.name, message])
  return error
}

export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(text)
}

/** Deterministic non-block-aligned byte pattern (period 251). */
export function countingBytes(length: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, (_, i) => i % 251)
}

export function flipFirstChar(text: string): string {
  return `${text[0] === 'A' ? 'B' : 'A'}${text.slice(1)}`
}

export function replaceField(ticket: string, index: number, replace: (field: string) => string): string {
  return ticket
    .split('*')
    .map((field, i) => (i === index ? replace(field) : field))
    .join('*')
}

/** Toggles the LSB of the last base64url character to produce a non-canonical encoding when unused bits exist. */
export function nonCanonicalBase64url(field: string): string {
  return field.slice(0, -1) + B64_ALPHABET[B64_ALPHABET.indexOf(field.at(-1)!) ^ 1]
}

/** Recursively converts `{ hex: "..." }` fixture objects into `Uint8Array` instances. */
export function reviveHex(value: unknown): unknown {
  if (typeof value !== 'object' || value === null) return value
  if (Array.isArray(value)) return value.map((item) => reviveHex(item))
  const entries = Object.entries(value)
  if (entries.length === 1 && entries[0]?.[0] === 'hex') {
    const hex = entries[0][1] as string
    return Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16))
  }
  return Object.fromEntries(entries.map(([k, v]) => [k, reviveHex(v)]))
}

/** Runs `test` when the runtime supports all primitives; otherwise asserts `createSealer` rejects with `UNSUPPORTED`. */
export async function withSealer(
  keys: Key | readonly [Key, ...Key[]],
  options: SealerOptions,
  test: (sealer: Sealer) => Promise<void>,
): Promise<void> {
  if (await runtimeSupports(keys, options.algorithm)) {
    await test(await createSealer(keys, options))
    return
  }
  const error = await assertIronError(createSealer(keys, options), 'UNSUPPORTED')
  assert.ok(error.cause instanceof Error)
}

export async function runtimeSupports(
  keys: Key | readonly Key[],
  algorithms: Algorithm | readonly Algorithm[],
): Promise<boolean> {
  const primitives = [algorithms].flat().flatMap((alg) => alg.split('+'))
  for (const { kdf } of [keys].flat()) {
    primitives.push(...(typeof kdf === 'string' ? [kdf] : [kdf.name, kdf.ticketKdf]))
  }
  const supported = await Promise.all(primitives.map(probePrimitive))
  return !supported.includes(false)
}

function probePrimitive(name: string): Promise<boolean> {
  let cached = probeCache.get(name)
  if (!cached) {
    cached = runPrimitive(name).then(
      () => true,
      () => false,
    )
    probeCache.set(name, cached)
  }
  return cached
}

/** Independently probes WebCrypto for a single cipher, MAC, or KDF primitive using production parameters. */
async function runPrimitive(name: string): Promise<unknown> {
  const { subtle } = crypto
  const zeros = (length: number) => new Uint8Array(length)
  const hash = name
    .slice(name.indexOf('-') + 1)
    .replace(/^sha(?!3-)/, 'SHA-')
    .toUpperCase()
  const importKey = (algorithm: string | { name: string }, length: number, usage: KeyUsage) =>
    subtle
      .importKey('raw', zeros(length), algorithm, false, [usage])
      .catch(() => subtle.importKey('raw-secret' as 'raw', zeros(length), algorithm, false, [usage]))

  const aes = /^aes-(\d+)-(gcm|ocb|ctr|cbc)$/.exec(name)
  if (aes || name === 'chacha20-poly1305') {
    const cipher = aes ? `AES-${aes[2]!.toUpperCase()}` : 'ChaCha20-Poly1305'
    const key = await importKey(cipher, aes ? Number(aes[1]) / 8 : 32, 'encrypt')
    const params =
      cipher === 'AES-CTR'
        ? { name: cipher, counter: zeros(16), length: 128 }
        : cipher === 'AES-CBC'
          ? { name: cipher, iv: zeros(16) }
          : { name: cipher, iv: zeros(12), additionalData: utf8('Fe26.3'), tagLength: 128 }
    return await subtle.encrypt(params, key, zeros(1))
  }
  if (name.startsWith('hmac-')) {
    return await subtle.sign('HMAC', await importKey({ name: 'HMAC', hash } as { name: string }, 32, 'sign'), zeros(1))
  }
  if (name.startsWith('kmac')) {
    const algorithm = { name: name.toUpperCase(), length: 256, outputLength: 256, customization: utf8('Fe26.3') }
    return await subtle.sign(algorithm, await importKey(algorithm, 32, 'sign'), zeros(1))
  }
  if (name.startsWith('hkdf-')) {
    return await subtle.deriveBits(
      { name: 'HKDF', hash, salt: zeros(24), info: zeros(32) },
      await importKey('HKDF', 32, 'deriveBits'),
      256,
    )
  }
  if (name.startsWith('pbkdf2-')) {
    return await subtle.deriveBits(
      { name: 'PBKDF2', hash, salt: zeros(8), iterations: 1 },
      await importKey('PBKDF2', 32, 'deriveBits'),
      256,
    )
  }
  const argon2 = name.replace('argon', 'Argon')
  const params = { name: argon2, nonce: zeros(8), memory: 8, passes: 1, parallelism: 1 }
  return await subtle.deriveBits(params, await importKey(argon2, 32, 'deriveBits'), 256)
}
