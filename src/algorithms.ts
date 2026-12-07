import { concatUint8Arrays } from 'uint8array-extras'
import { type Bytes, encodeUtf8 } from './encoding.ts'
import { IronError } from './errors.ts'

/** A hash function, as it appears in the name of a MAC or of a KDF. */
export type Hash = 'sha1' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256' | 'sha3-384' | 'sha3-512'

/** An authenticated cipher. */
export type Aead = `aes-${128 | 192 | 256}-${'gcm' | 'ocb'}` | 'chacha20-poly1305'

/** A cipher without authentication, which is only used together with a {@link Mac}. */
export type Cipher = `aes-${128 | 192 | 256}-${'ctr' | 'cbc'}`

/** A message authentication code. */
export type Mac = `hmac-${Hash}` | 'kmac128' | 'kmac256'

/**
 * What a ticket is sealed with: an AEAD, an AEAD with a key commitment check, or a cipher and a MAC in
 * encrypt-then-MAC order.
 */
export type Algorithm = Aead | `${Aead}+commit` | `${Cipher}+${Mac}`

/** How an algorithm turns a payload into the body of a ticket and back, with the key material of that ticket. */
export interface Suite {
  algorithm: string
  /** What a ticket carries in place of the algorithm's name. */
  code: string
  keyMaterialLength: number
  encrypt(keyMaterial: Bytes, payload: Bytes, associatedData: Bytes): Promise<Bytes>
  /** Rejects when the body does not authenticate. */
  decrypt(keyMaterial: Bytes, body: Bytes, associatedData: Bytes): Promise<Bytes>
}

interface CipherSpec {
  code: string
  name: string
  keyLength: number
  ivLength: number
}

interface MacSpec {
  code: string
  algorithm: { name: string; hash?: string; outputLength?: number; customization?: Bytes }
  keyLength: number
  tagLength: number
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

const MACS: Record<Mac, MacSpec> = {
  'hmac-sha1': { code: 'HS1', algorithm: { name: 'HMAC', hash: 'SHA-1' }, keyLength: 20, tagLength: 20 },
  'hmac-sha256': { code: 'HS256', algorithm: { name: 'HMAC', hash: 'SHA-256' }, keyLength: 32, tagLength: 32 },
  'hmac-sha384': { code: 'HS384', algorithm: { name: 'HMAC', hash: 'SHA-384' }, keyLength: 48, tagLength: 48 },
  'hmac-sha512': { code: 'HS512', algorithm: { name: 'HMAC', hash: 'SHA-512' }, keyLength: 64, tagLength: 64 },
  'hmac-sha3-256': { code: 'HS3-256', algorithm: { name: 'HMAC', hash: 'SHA3-256' }, keyLength: 32, tagLength: 32 },
  'hmac-sha3-384': { code: 'HS3-384', algorithm: { name: 'HMAC', hash: 'SHA3-384' }, keyLength: 48, tagLength: 48 },
  'hmac-sha3-512': { code: 'HS3-512', algorithm: { name: 'HMAC', hash: 'SHA3-512' }, keyLength: 64, tagLength: 64 },
  'kmac128': { code: 'K128', algorithm: { name: 'KMAC128', ...KMAC_PARAMS }, keyLength: 16, tagLength: 32 },
  'kmac256': { code: 'K256', algorithm: { name: 'KMAC256', ...KMAC_PARAMS }, keyLength: 32, tagLength: 32 },
}

export function resolveSuite(algorithm: Algorithm): Suite {
  for (const [name, cipher] of Object.entries(AEADS)) {
    if (algorithm === name) return aead(name, cipher)
    if (algorithm === `${name}+commit`) return committing(aead(name, cipher))
  }
  for (const [cipherName, cipher] of Object.entries(CIPHERS)) {
    for (const [macName, mac] of Object.entries(MACS)) {
      if (algorithm === `${cipherName}+${macName}`) return encryptThenMac(algorithm, cipher, mac)
    }
  }
  throw new IronError('OPTIONS', `Unknown algorithm: ${algorithm}`)
}

function aead(algorithm: string, cipher: CipherSpec): Suite {
  return {
    algorithm,
    code: cipher.code,
    keyMaterialLength: cipher.keyLength + cipher.ivLength,
    encrypt(keyMaterial, payload, associatedData) {
      const [key, iv] = split(keyMaterial, cipher.keyLength, cipher.ivLength)
      return runCipher('encrypt', cipher, key, iv, payload, associatedData)
    },
    decrypt(keyMaterial, body, associatedData) {
      const [key, iv] = split(keyMaterial, cipher.keyLength, cipher.ivLength)
      return runCipher('decrypt', cipher, key, iv, body, associatedData)
    },
  }
}

const CHECK_LENGTH = 16

/**
 * AES-GCM, AES-OCB and ChaCha20-Poly1305 do not commit to their key: one ciphertext can be built to authenticate
 * under many keys, so that a single forged ticket tests many guesses of a weak secret. The body therefore starts with
 * a check value from the ticket's key material, which only one key produces.
 * https://www.rfc-editor.org/rfc/rfc9771.html#section-4.3.3
 */
function committing(inner: Suite): Suite {
  return {
    algorithm: `${inner.algorithm}+commit`,
    code: `${inner.code}.KC`,
    keyMaterialLength: inner.keyMaterialLength + CHECK_LENGTH,
    async encrypt(keyMaterial, payload, associatedData) {
      const [, check] = split(keyMaterial, inner.keyMaterialLength, CHECK_LENGTH)
      return concatUint8Arrays([check, await inner.encrypt(keyMaterial, payload, associatedData)])
    },
    async decrypt(keyMaterial, body, associatedData) {
      const [, check] = split(keyMaterial, inner.keyMaterialLength, CHECK_LENGTH)
      if (!timingSafeEqual(body.subarray(0, CHECK_LENGTH), check)) throw new Error('The check value does not match')
      return await inner.decrypt(keyMaterial, body.subarray(CHECK_LENGTH), associatedData)
    },
  }
}

function encryptThenMac(algorithm: string, cipher: CipherSpec, mac: MacSpec): Suite {
  return {
    algorithm,
    code: `${cipher.code}.${mac.code}`,
    keyMaterialLength: cipher.keyLength + mac.keyLength + cipher.ivLength,
    async encrypt(keyMaterial, payload, associatedData) {
      const [cipherKey, macKey, iv] = split(keyMaterial, cipher.keyLength, mac.keyLength, cipher.ivLength)
      const ciphertext = await runCipher('encrypt', cipher, cipherKey, iv, payload)
      const signingKey = await importKey(mac.algorithm, macKey, 'sign')
      const tag = await crypto.subtle.sign(mac.algorithm, signingKey, macInput(associatedData, ciphertext))
      return concatUint8Arrays([ciphertext, tag])
    },
    async decrypt(keyMaterial, body, associatedData) {
      const [cipherKey, macKey, iv] = split(keyMaterial, cipher.keyLength, mac.keyLength, cipher.ivLength)
      const ciphertext = body.subarray(0, -mac.tagLength)
      const tag = body.subarray(-mac.tagLength)
      const verifyingKey = await importKey(mac.algorithm, macKey, 'verify')
      const authentic = await crypto.subtle.verify(
        mac.algorithm,
        verifyingKey,
        tag,
        macInput(associatedData, ciphertext),
      )
      if (!authentic) throw new Error('The MAC does not match')
      return await runCipher('decrypt', cipher, cipherKey, iv, ciphertext)
    },
  }
}

/**
 * The MAC covers the associated data, the ciphertext, and the length of the associated data in bits as a 64-bit
 * integer, so that the place where one ends and the other begins is authenticated too.
 * https://www.rfc-editor.org/rfc/rfc7518.html#section-5.2.2.1
 */
function macInput(associatedData: Bytes, ciphertext: Bytes): Bytes {
  const length = new DataView(new ArrayBuffer(8))
  length.setBigUint64(0, BigInt(associatedData.length) * 8n)
  return concatUint8Arrays([associatedData, ciphertext, length.buffer])
}

function split<Lengths extends number[]>(bytes: Bytes, ...lengths: Lengths): { [Index in keyof Lengths]: Bytes } {
  const parts: Bytes[] = []
  let start = 0
  for (const length of lengths) {
    parts.push(bytes.subarray(start, start + length))
    start += length
  }
  return parts as { [Index in keyof Lengths]: Bytes }
}

async function runCipher(
  operation: 'encrypt' | 'decrypt',
  cipher: CipherSpec,
  key: Bytes,
  iv: Bytes,
  data: Bytes,
  additionalData?: Bytes,
): Promise<Bytes> {
  const cryptoKey = await importKey(cipher.name, key, operation)
  const result = await crypto.subtle[operation](cipherParams(cipher.name, iv, additionalData), cryptoKey, data)
  return new Uint8Array(result)
}

function cipherParams(name: string, iv: Bytes, additionalData?: Bytes): AesCtrParams | AesCbcParams | AesGcmParams {
  // The whole 16-byte block is the counter.
  if (name === 'AES-CTR') return { name, counter: iv, length: 128 }
  if (name === 'AES-CBC') return { name, iv }
  return { name, iv, additionalData, tagLength: 128 }
}

/** Takes the same time wherever the first difference is, so that it does not show how much of a secret matched. */
function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let difference = 0
  for (let i = 0; i < a.length; i++) difference |= a[i]! ^ b[i]!
  return difference === 0
}

const RAW_SECRET_ONLY = ['AES-OCB', 'ChaCha20-Poly1305', 'KMAC128', 'KMAC256', 'Argon2d', 'Argon2i', 'Argon2id']

/**
 * Imports bytes as a key that cannot be exported and has one usage. The algorithms that the modern-algorithms draft
 * adds take their bytes only in the "raw-secret" format, which a runtime without that draft does not know.
 * https://wicg.github.io/webcrypto-modern-algos/#subtlecrypto-interface-keyformat
 */
export function importKey(algorithm: string | { name: string }, bytes: Bytes, usage: KeyUsage): Promise<CryptoKey> {
  const name = typeof algorithm === 'string' ? algorithm : algorithm.name
  const format = RAW_SECRET_ONLY.includes(name) ? 'raw-secret' : 'raw'
  return crypto.subtle.importKey(format, bytes, algorithm, false, [usage])
}
