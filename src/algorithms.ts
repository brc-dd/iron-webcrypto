import { type Bytes, concat, encodeUtf8 } from './encoding.ts'
import { argError, formatValue } from './validate.ts'

/** Hash algorithm name used in MAC and KDF identifiers. */
export type Hash = 'sha1' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256' | 'sha3-384' | 'sha3-512'

/** Authenticated encryption with associated data (AEAD) algorithm. */
export type Aead = `aes-${128 | 192 | 256}-${'gcm' | 'ocb'}` | 'chacha20-poly1305'

/** Unauthenticated cipher, paired with a {@link Mac} in encrypt-then-MAC mode. */
export type Cipher = `aes-${128 | 192 | 256}-${'ctr' | 'cbc'}`

/** Message authentication code algorithm. */
export type Mac = `hmac-${Hash}` | 'kmac128' | 'kmac256'

/** Ticket encryption algorithm: an AEAD, or a cipher paired with a MAC (`cipher+mac`). */
export type Algorithm = Aead | `${Cipher}+${Mac}`

/** Resolved cryptographic suite for encrypting and authenticating ticket payloads. */
export interface Suite {
  readonly algorithm: string
  /** Compact algorithm identifier written into the ticket header. */
  readonly code: string
  readonly keyMaterialLength: number
  encrypt(keyMaterial: Bytes, payload: Bytes, associatedData: Bytes): Promise<Bytes>
  /** Returns decrypted payload bytes, or `undefined` (or rejects) if authentication fails. */
  decrypt(keyMaterial: Bytes, body: Bytes, associatedData: Bytes): Promise<Bytes | undefined>
}

interface CipherSpec {
  readonly code: string
  readonly name: string
  readonly keyLength: number
  readonly ivLength: number
}

interface MacSpec {
  readonly code: string
  readonly algorithm: { name: string; hash?: string; outputLength?: number; customization?: Bytes }
  readonly keyLength: number
  readonly tagLength: number
}

/** Maps public hash identifiers to their WebCrypto algorithm names. */
export const HASHES: Record<Hash, string> = {
  'sha1': 'SHA-1',
  'sha256': 'SHA-256',
  'sha384': 'SHA-384',
  'sha512': 'SHA-512',
  'sha3-256': 'SHA3-256',
  'sha3-384': 'SHA3-384',
  'sha3-512': 'SHA3-512',
}

const AEADS: Record<Aead, CipherSpec> = {
  'aes-128-gcm': { code: 'A128GCM', name: 'AES-GCM', keyLength: 16, ivLength: 12 },
  'aes-192-gcm': { code: 'A192GCM', name: 'AES-GCM', keyLength: 24, ivLength: 12 },
  'aes-256-gcm': { code: 'A256GCM', name: 'AES-GCM', keyLength: 32, ivLength: 12 },
  'aes-128-ocb': { code: 'A128OCB', name: 'AES-OCB', keyLength: 16, ivLength: 12 },
  'aes-192-ocb': { code: 'A192OCB', name: 'AES-OCB', keyLength: 24, ivLength: 12 },
  'aes-256-ocb': { code: 'A256OCB', name: 'AES-OCB', keyLength: 32, ivLength: 12 },
  'chacha20-poly1305': { code: 'C20P', name: 'ChaCha20-Poly1305', keyLength: 32, ivLength: 12 },
}

const CIPHERS: Record<Cipher, CipherSpec> = {
  'aes-128-ctr': { code: 'A128CTR', name: 'AES-CTR', keyLength: 16, ivLength: 16 },
  'aes-192-ctr': { code: 'A192CTR', name: 'AES-CTR', keyLength: 24, ivLength: 16 },
  'aes-256-ctr': { code: 'A256CTR', name: 'AES-CTR', keyLength: 32, ivLength: 16 },
  'aes-128-cbc': { code: 'A128CBC', name: 'AES-CBC', keyLength: 16, ivLength: 16 },
  'aes-192-cbc': { code: 'A192CBC', name: 'AES-CBC', keyLength: 24, ivLength: 16 },
  'aes-256-cbc': { code: 'A256CBC', name: 'AES-CBC', keyLength: 32, ivLength: 16 },
}

const KMAC_PARAMS = { outputLength: 256, customization: /* @__PURE__ */ encodeUtf8('Fe26.3') }
const hmac = (code: string, hash: Hash, len: number): MacSpec => ({
  code,
  algorithm: { name: 'HMAC', hash: HASHES[hash] },
  keyLength: len,
  tagLength: len,
})
const kmac = (code: string, name: string, keyLength: number): MacSpec => ({
  code,
  algorithm: { name, ...KMAC_PARAMS },
  keyLength,
  tagLength: 32,
})

const MACS: Record<Mac, MacSpec> = {
  'hmac-sha1': /* @__PURE__ */ hmac('HS1', 'sha1', 20),
  'hmac-sha256': /* @__PURE__ */ hmac('HS256', 'sha256', 32),
  'hmac-sha384': /* @__PURE__ */ hmac('HS384', 'sha384', 48),
  'hmac-sha512': /* @__PURE__ */ hmac('HS512', 'sha512', 64),
  'hmac-sha3-256': /* @__PURE__ */ hmac('HS3-256', 'sha3-256', 32),
  'hmac-sha3-384': /* @__PURE__ */ hmac('HS3-384', 'sha3-384', 48),
  'hmac-sha3-512': /* @__PURE__ */ hmac('HS3-512', 'sha3-512', 64),
  'kmac128': /* @__PURE__ */ kmac('K128', 'KMAC128', 16),
  'kmac256': /* @__PURE__ */ kmac('K256', 'KMAC256', 32),
}

const CHECK_LENGTH = 32

// Modern WebCrypto draft algorithms require 'raw-secret' key format instead of 'raw'.
// https://wicg.github.io/webcrypto-modern-algos/#subtlecrypto-interface-keyformat
const RAW_SECRET_ALGORITHMS = /* @__PURE__ */ new Set([
  'AES-OCB',
  'ChaCha20-Poly1305',
  'KMAC128',
  'KMAC256',
  'Argon2d',
  'Argon2i',
  'Argon2id',
])

/** Resolves an algorithm name into an executable {@link Suite}, or throws `TypeError`/`RangeError`. */
export function resolveSuite(algorithm: Algorithm): Suite {
  if (typeof algorithm === 'string') {
    if (Object.hasOwn(AEADS, algorithm)) return createAeadSuite(algorithm, AEADS[algorithm as Aead])
    const plus = algorithm.indexOf('+')
    if (plus !== -1) {
      const cipherName = algorithm.slice(0, plus)
      const macName = algorithm.slice(plus + 1)
      if (Object.hasOwn(CIPHERS, cipherName) && Object.hasOwn(MACS, macName)) {
        return createEtMSuite(algorithm, CIPHERS[cipherName as Cipher], MACS[macName as Mac])
      }
    }
  }
  throw argError(
    typeof algorithm === 'string',
    `algorithm must be the name of an algorithm, not ${formatValue(algorithm)}`,
  )
}

/** Imports raw key bytes as a non-extractable single-usage `CryptoKey`. */
export function importRawKey(algorithm: string | { name: string }, bytes: Bytes, usage: KeyUsage): Promise<CryptoKey> {
  const name = typeof algorithm === 'string' ? algorithm : algorithm.name
  return crypto.subtle.importKey(RAW_SECRET_ALGORITHMS.has(name) ? 'raw-secret' : 'raw', bytes, algorithm, false, [
    usage,
  ])
}

/** Builds WebCrypto cipher parameters for AES-CTR, AES-CBC, or 128-bit-tag AEAD ciphers. */
export function cipherParams(
  name: string,
  iv: Bytes,
  additionalData?: Bytes,
): AesCtrParams | AesCbcParams | AesGcmParams {
  if (name === 'AES-CTR') return { name, counter: iv, length: 128 }
  if (name === 'AES-CBC') return { name, iv }
  return additionalData ? { name, iv, additionalData, tagLength: 128 } : { name, iv, tagLength: 128 }
}

/** Constant-time byte-slice comparison for equal-length slices. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

/**
 * AEAD suite with a 32-byte key-commitment prefix derived from ticket key material (RFC 9771 §4.3.3),
 * preventing multi-key forgery against non-committing AEADs (AES-GCM, AES-OCB, ChaCha20-Poly1305).
 */
function createAeadSuite(algorithm: string, cipher: CipherSpec): Suite {
  return {
    algorithm,
    code: cipher.code,
    keyMaterialLength: cipher.keyLength + cipher.ivLength + CHECK_LENGTH,
    async encrypt(keyMaterial, payload, associatedData) {
      const [key, iv, check] = slice3(keyMaterial, cipher.keyLength, cipher.ivLength, CHECK_LENGTH)
      return concat(check, await runCipher('encrypt', cipher.name, key, iv, payload, associatedData))
    },
    async decrypt(keyMaterial, body, associatedData) {
      const [key, iv, check] = slice3(keyMaterial, cipher.keyLength, cipher.ivLength, CHECK_LENGTH)
      if (!timingSafeEqual(body.subarray(0, CHECK_LENGTH), check)) return undefined
      return await runCipher('decrypt', cipher.name, key, iv, body.subarray(CHECK_LENGTH), associatedData)
    },
  }
}

/** Encrypt-then-MAC suite with RFC 7518 §5.2.2.1 AAD bit-length framing. */
function createEtMSuite(algorithm: string, cipher: CipherSpec, mac: MacSpec): Suite {
  return {
    algorithm,
    code: `${cipher.code}.${mac.code}`,
    keyMaterialLength: cipher.keyLength + mac.keyLength + cipher.ivLength,
    async encrypt(keyMaterial, payload, associatedData) {
      const [cipherKey, macKey, iv] = slice3(keyMaterial, cipher.keyLength, mac.keyLength, cipher.ivLength)
      const ciphertext = await runCipher('encrypt', cipher.name, cipherKey, iv, payload)
      const signKey = await importRawKey(mac.algorithm, macKey, 'sign')
      const tag = await crypto.subtle.sign(mac.algorithm, signKey, buildMacInput(associatedData, ciphertext))
      return concat(ciphertext, new Uint8Array(tag))
    },
    async decrypt(keyMaterial, body, associatedData) {
      if (body.length < mac.tagLength) return undefined
      const [cipherKey, macKey, iv] = slice3(keyMaterial, cipher.keyLength, mac.keyLength, cipher.ivLength)
      const splitAt = body.length - mac.tagLength
      const ciphertext = body.subarray(0, splitAt)
      const verifyKey = await importRawKey(mac.algorithm, macKey, 'verify')
      const valid = await crypto.subtle.verify(
        mac.algorithm,
        verifyKey,
        body.subarray(splitAt),
        buildMacInput(associatedData, ciphertext),
      )
      if (!valid) return undefined
      return await runCipher('decrypt', cipher.name, cipherKey, iv, ciphertext)
    },
  }
}

function slice3(bytes: Bytes, a: number, b: number, c: number): [Bytes, Bytes, Bytes] {
  return [bytes.subarray(0, a), bytes.subarray(a, a + b), bytes.subarray(a + b, a + b + c)]
}

/** Frames `associatedData || ciphertext || uint64be(associatedData.length * 8)` per RFC 7518 §5.2.2.1. */
function buildMacInput(associatedData: Bytes, ciphertext: Bytes): Bytes {
  const out = concat(associatedData, ciphertext, new Uint8Array(8))
  new DataView(out.buffer).setBigUint64(out.length - 8, BigInt(associatedData.length) * 8n)
  return out
}

async function runCipher(
  op: 'encrypt' | 'decrypt',
  name: string,
  key: Bytes,
  iv: Bytes,
  data: Bytes,
  additionalData?: Bytes,
): Promise<Bytes> {
  const cryptoKey = await importRawKey(name, key, op)
  return new Uint8Array(await crypto.subtle[op](cipherParams(name, iv, additionalData), cryptoKey, data))
}
