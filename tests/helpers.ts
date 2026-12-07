import { assertEquals, assertRejects } from '@std/assert'
import {
  type Algorithm,
  createSealer,
  IronError,
  type IronErrorCode,
  type Key,
  type Sealer,
  type SealerOptions,
} from 'iron-webcrypto'

export const KEY: Key = { secret: 'a secret that only the tests know', kdf: 'hkdf-sha256' }
export const VALUE = { user: 42, roles: ['admin', 'ünïcödé'], nested: { ok: true, nothing: null } }

export const HASHES = ['sha1', 'sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512'] as const

const AEADS = [
  'aes-128-gcm',
  'aes-192-gcm',
  'aes-256-gcm',
  'aes-128-ocb',
  'aes-192-ocb',
  'aes-256-ocb',
  'chacha20-poly1305',
] as const
const CIPHERS = ['aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr', 'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc'] as const
const MACS = [...HASHES.map((hash) => `hmac-${hash}` as const), 'kmac128', 'kmac256'] as const

export const ALGORITHMS = [
  ...AEADS,
  ...AEADS.map((aead) => `${aead}+commit` as const),
  ...CIPHERS.flatMap((cipher) => MACS.map((mac) => `${cipher}+${mac}` as const)),
]

/** Asserts that a promise rejects with an `IronError` of this code, and of this message when one is given. */
export async function assertCode(promise: Promise<unknown>, code: IronErrorCode, message?: string): Promise<IronError> {
  const error = await assertRejects(() => promise, IronError)
  assertEquals(error.code, code)
  if (message !== undefined) assertEquals(error.message, message)
  return error
}

/** A value of a fixture, with every `{ "hex": … }` in it turned into bytes. */
export function revive<T>(value: unknown): T {
  if (typeof value !== 'object' || value === null) return value as T
  if (Array.isArray(value)) return value.map((item) => revive(item)) as T
  const entries = Object.entries(value)
  const [first] = entries
  if (entries.length === 1 && first?.[0] === 'hex') {
    return Uint8Array.from((first[1] as string).match(/../g) ?? [], (byte) => parseInt(byte, 16)) as T
  }
  return Object.fromEntries(entries.map(([key, item]) => [key, revive(item)])) as T
}

/**
 * Runs `body` with a sealer. Where WebCrypto lacks something that the keys or the algorithms need, asserts in its
 * place that creating the sealer is refused as UNSUPPORTED.
 */
export async function withSealer(
  keys: Key | readonly [Key, ...Key[]],
  options: SealerOptions,
  body: (sealer: Sealer) => Promise<void>,
): Promise<void> {
  if (await runtimeHas(keys, options.algorithm)) return await body(await createSealer(keys, options))
  await assertCode(createSealer(keys, options), 'UNSUPPORTED')
}

/** Whether WebCrypto, asked without this package, runs every primitive that the keys and the algorithms name. */
async function runtimeHas(keys: Key | readonly Key[], algorithms: Algorithm | readonly Algorithm[]): Promise<boolean> {
  const names = [algorithms].flat().flatMap((algorithm) => algorithm.split('+'))
  for (const { kdf } of [keys].flat()) names.push(...(typeof kdf === 'string' ? [kdf] : [kdf.name, kdf.ticketKdf]))
  const answers = await Promise.all(names.filter((name) => name !== 'commit').map(probe))
  return !answers.includes(false)
}

const probes = new Map<string, Promise<boolean>>()

function probe(name: string): Promise<boolean> {
  let answer = probes.get(name)
  if (!answer) probes.set(name, answer = runPrimitive(name).then(() => true, () => false))
  return answer
}

async function runPrimitive(name: string): Promise<unknown> {
  const { subtle } = crypto
  const zeros = (length: number) => new Uint8Array(length)
  // WebCrypto's name for the hash after the first dash: SHA-256 for `hmac-sha256`, SHA3-256 for `hkdf-sha3-256`.
  const hash = name.slice(name.indexOf('-') + 1).replace(/^sha(?!3-)/, 'SHA-').toUpperCase()
  // The newer algorithms take their key only as "raw-secret", which an older runtime does not know.
  const importKey = (algorithm: AlgorithmIdentifier | HmacImportParams, length: number, usage: KeyUsage) =>
    subtle.importKey('raw', zeros(length), algorithm, false, [usage])
      .catch(() => subtle.importKey('raw-secret', zeros(length), algorithm, false, [usage]))

  const aes = /^aes-(\d+)-(gcm|ocb|ctr|cbc)$/.exec(name)
  if (aes || name === 'chacha20-poly1305') {
    const algorithm = aes ? `AES-${aes[2]!.toUpperCase()}` : 'ChaCha20-Poly1305'
    const key = await importKey(algorithm, aes ? Number(aes[1]) / 8 : 32, 'encrypt')
    const params = algorithm === 'AES-CTR'
      ? { name: algorithm, counter: zeros(16), length: 128 }
      : { name: algorithm, iv: zeros(algorithm === 'AES-CBC' ? 16 : 12) }
    return await subtle.encrypt(params, key, zeros(1))
  }
  if (name.startsWith('hmac-')) {
    return await subtle.sign('HMAC', await importKey({ name: 'HMAC', hash }, 32, 'sign'), zeros(1))
  }
  if (name.startsWith('kmac')) {
    const algorithm = { name: name.toUpperCase(), outputLength: 256 }
    return await subtle.sign(algorithm, await importKey(algorithm, 32, 'sign'), zeros(1))
  }
  if (name.startsWith('hkdf-')) {
    const params = { name: 'HKDF', hash, salt: zeros(0), info: zeros(0) }
    return await subtle.deriveBits(params, await importKey('HKDF', 32, 'deriveBits'), 256)
  }
  if (name.startsWith('pbkdf2-')) {
    const params = { name: 'PBKDF2', hash, salt: zeros(8), iterations: 1 }
    return await subtle.deriveBits(params, await importKey('PBKDF2', 32, 'deriveBits'), 256)
  }
  const algorithm = name.replace('argon', 'Argon')
  const params = { name: algorithm, nonce: zeros(8), memory: 8, passes: 1, parallelism: 1 }
  return await subtle.deriveBits(params, await importKey(algorithm, 32, 'deriveBits'), 256)
}
