import { type Bytes, encodeUtf8, timingSafeEqual } from './encoding.ts'
import { IronError } from './errors.ts'
import { nameError } from './validate.ts'

/** Hash function supported for HMAC, HKDF, and PBKDF2. Avoid `sha1` unless required for interoperability. */
export type Hash = 'sha1' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256' | 'sha3-384' | 'sha3-512'

/** Authenticated encryption (AEAD) algorithm. */
export type Aead = `aes-${128 | 192 | 256}-${'gcm' | 'ocb'}` | 'chacha20-poly1305'

/** Encryption-only cipher, paired with a {@link Mac} in Encrypt-then-MAC mode. */
export type Cipher = `aes-${128 | 192 | 256}-${'ctr' | 'cbc'}`

/** Message authentication code paired with a {@link Cipher}. */
export type Mac = `hmac-${Hash}` | 'kmac128' | 'kmac256'

/**
 * Ticket encryption algorithm: either an {@link Aead} or a `${Cipher}+${Mac}` pair (e.g. `'aes-256-cbc+hmac-sha256'`).
 *
 * `'aes-256-gcm'` is the recommended default and is supported across all major WebCrypto runtimes.
 */
export type Algorithm = Aead | `${Cipher}+${Mac}`

/** Internal cryptographic suite bound to an {@link Algorithm}. All lengths are in bytes. */
export interface Suite {
  readonly algorithm: string
  /** Wire-format algorithm code written into the ticket header. */
  readonly code: string
  /** Total HKDF output keying material length required per ticket, in bytes. */
  readonly keyMaterialLength: number
  /** Exact raw body length in bytes for a given payload byte length. */
  bodyLength(payloadLength: number): number
  encrypt(keyMaterial: Bytes, payload: Bytes, associatedData: Bytes): Promise<Bytes>
  decrypt(keyMaterial: Bytes, body: Bytes, associatedData: Bytes): Promise<Bytes>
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

const CHECK_BYTES = 32
const AEAD_TAG_BYTES = 16
const AES_BLOCK_BYTES = 16

/** Mapping from package hash names to WebCrypto digest names. */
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

const hmacSpec = (code: string, hash: Hash, length: number): MacSpec => ({
  code,
  algorithm: { name: 'HMAC', hash: HASHES[hash] },
  keyLength: length,
  tagLength: length,
})

const kmacSpec = (code: string, name: string, keyLength: number): MacSpec => ({
  code,
  algorithm: { name, ...KMAC_PARAMS },
  keyLength,
  tagLength: 32,
})

const MACS: Record<Mac, MacSpec> = {
  'hmac-sha1': /* @__PURE__ */ hmacSpec('HS1', 'sha1', 20),
  'hmac-sha256': /* @__PURE__ */ hmacSpec('HS256', 'sha256', 32),
  'hmac-sha384': /* @__PURE__ */ hmacSpec('HS384', 'sha384', 48),
  'hmac-sha512': /* @__PURE__ */ hmacSpec('HS512', 'sha512', 64),
  'hmac-sha3-256': /* @__PURE__ */ hmacSpec('HS3-256', 'sha3-256', 32),
  'hmac-sha3-384': /* @__PURE__ */ hmacSpec('HS3-384', 'sha3-384', 48),
  'hmac-sha3-512': /* @__PURE__ */ hmacSpec('HS3-512', 'sha3-512', 64),
  'kmac128': /* @__PURE__ */ kmacSpec('K128', 'KMAC128', 16),
  'kmac256': /* @__PURE__ */ kmacSpec('K256', 'KMAC256', 32),
}

// Modern WebCrypto algorithms import symmetric secrets with format 'raw-secret' instead of 'raw'.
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

/** Resolves an algorithm name into its cryptographic {@link Suite}. */
export function resolveSuite(algorithm: Algorithm): Suite {
  if (typeof algorithm === 'string') {
    if (Object.hasOwn(AEADS, algorithm)) return createAeadSuite(algorithm, AEADS[algorithm as Aead])
    const sep = algorithm.indexOf('+')
    if (sep !== -1) {
      const cipher = algorithm.slice(0, sep)
      const mac = algorithm.slice(sep + 1)
      if (Object.hasOwn(CIPHERS, cipher) && Object.hasOwn(MACS, mac)) {
        return createEtmSuite(algorithm, CIPHERS[cipher as Cipher], MACS[mac as Mac])
      }
    }
  }
  throw nameError(algorithm, 'algorithm must be a supported algorithm name')
}

/** Verifies at setup time that the runtime's WebCrypto implementation can run `suite`. */
export async function probeSuite(suite: Suite): Promise<void> {
  const keyMaterial = new Uint8Array(suite.keyMaterialLength)
  const sample = encodeUtf8('Fe26.3')
  try {
    const body = await suite.encrypt(keyMaterial, sample, sample)
    const plain = await suite.decrypt(keyMaterial, body, sample)
    if (!timingSafeEqual(plain, sample)) throw new Error('Round-trip mismatch')
  } catch (cause) {
    throw new IronError('UNSUPPORTED', `Runtime does not support ${suite.algorithm}`, { cause })
  }
}

/** Imports non-extractable raw key material with a single usage. */
export function importRawKey(algorithm: string | { name: string }, bytes: Bytes, usage: KeyUsage): Promise<CryptoKey> {
  const name = typeof algorithm === 'string' ? algorithm : algorithm.name
  const format = RAW_SECRET_ALGORITHMS.has(name) ? 'raw-secret' : 'raw'
  return crypto.subtle.importKey(format, bytes, algorithm, false, [usage])
}

/** Builds WebCrypto cipher parameters for AES-CTR, AES-CBC, or an AEAD (128-bit tag). */
export function cipherParams(
  name: string,
  iv: Bytes,
  additionalData?: Bytes,
): AesCtrParams | AesCbcParams | AesGcmParams {
  if (name === 'AES-CTR') return { name, counter: iv, length: 128 }
  if (name === 'AES-CBC') return { name, iv }
  return { name, iv, additionalData: additionalData!, tagLength: 128 }
}

/**
 * AEAD suite with a 32-byte key-committing check value prepended to the ciphertext+tag (RFC 9771 §4.3.3).
 * Because AES-GCM, AES-OCB, and ChaCha20-Poly1305 are not key-committing, the check value derived from the
 * same HKDF output binds the body to the key and associated data before decryption.
 */
function createAeadSuite(algorithm: string, cipher: CipherSpec): Suite {
  return {
    algorithm,
    code: cipher.code,
    keyMaterialLength: cipher.keyLength + cipher.ivLength + CHECK_BYTES,
    bodyLength: (payloadLength) => CHECK_BYTES + payloadLength + AEAD_TAG_BYTES,
    async encrypt(keyMaterial, payload, associatedData) {
      const [key, iv, check] = splitKeyMaterial(keyMaterial, cipher.keyLength, cipher.ivLength, CHECK_BYTES)
      const ct = await runCipher('encrypt', cipher.name, key, iv, payload, associatedData)
      const body = new Uint8Array(CHECK_BYTES + ct.length)
      body.set(check, 0)
      body.set(ct, CHECK_BYTES)
      return body
    },
    async decrypt(keyMaterial, body, associatedData) {
      const [key, iv, check] = splitKeyMaterial(keyMaterial, cipher.keyLength, cipher.ivLength, CHECK_BYTES)
      if (body.length < CHECK_BYTES + AEAD_TAG_BYTES || !timingSafeEqual(body.subarray(0, CHECK_BYTES), check)) {
        throw new Error('Invalid check value')
      }
      return await runCipher('decrypt', cipher.name, key, iv, body.subarray(CHECK_BYTES), associatedData)
    },
  }
}

/** Encrypt-then-MAC suite with RFC 7518 §5.2.2.1 MAC input framing: `AD || C || BE64(8 * AD.length)`. */
function createEtmSuite(algorithm: string, cipher: CipherSpec, mac: MacSpec): Suite {
  const isCbc = cipher.name === 'AES-CBC'
  return {
    algorithm,
    code: `${cipher.code}.${mac.code}`,
    keyMaterialLength: cipher.keyLength + mac.keyLength + cipher.ivLength,
    bodyLength: (payloadLength) => {
      const cipherLen = isCbc ? payloadLength + AES_BLOCK_BYTES - (payloadLength % AES_BLOCK_BYTES) : payloadLength
      return cipherLen + mac.tagLength
    },
    async encrypt(keyMaterial, payload, associatedData) {
      const [cipherKey, macKey, iv] = splitKeyMaterial(keyMaterial, cipher.keyLength, mac.keyLength, cipher.ivLength)
      const ciphertext = await runCipher('encrypt', cipher.name, cipherKey, iv, payload)
      const signKey = await importRawKey(mac.algorithm, macKey, 'sign')
      const tag = new Uint8Array(
        await crypto.subtle.sign(mac.algorithm, signKey, buildMacInput(associatedData, ciphertext)),
      )
      const body = new Uint8Array(ciphertext.length + tag.length)
      body.set(ciphertext, 0)
      body.set(tag, ciphertext.length)
      return body
    },
    async decrypt(keyMaterial, body, associatedData) {
      if (body.length < mac.tagLength) throw new Error('Body shorter than MAC tag')
      const [cipherKey, macKey, iv] = splitKeyMaterial(keyMaterial, cipher.keyLength, mac.keyLength, cipher.ivLength)
      const splitAt = body.length - mac.tagLength
      const ciphertext = body.subarray(0, splitAt)
      const tag = body.subarray(splitAt)
      const verifyKey = await importRawKey(mac.algorithm, macKey, 'verify')
      const valid = await crypto.subtle.verify(mac.algorithm, verifyKey, tag, buildMacInput(associatedData, ciphertext))
      if (!valid) throw new Error('Invalid MAC tag')
      return await runCipher('decrypt', cipher.name, cipherKey, iv, ciphertext)
    },
  }
}

function splitKeyMaterial(material: Bytes, a: number, b: number, c: number): [Bytes, Bytes, Bytes] {
  return [material.subarray(0, a), material.subarray(a, a + b), material.subarray(a + b, a + b + c)]
}

function buildMacInput(associatedData: Bytes, ciphertext: Bytes): Bytes {
  const adLen = associatedData.length
  const out = new Uint8Array(adLen + ciphertext.length + 8)
  out.set(associatedData, 0)
  out.set(ciphertext, adLen)
  const view = new DataView(out.buffer)
  view.setUint32(out.length - 8, Math.floor(adLen / 0x2000_0000))
  view.setUint32(out.length - 4, (adLen * 8) >>> 0)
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
