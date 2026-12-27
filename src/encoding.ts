/** `Uint8Array` backed by a non-shared `ArrayBuffer`, as required by WebCrypto. */
export type Bytes = Uint8Array<ArrayBuffer>

const utf8Encoder = /* @__PURE__ */ new TextEncoder()
const utf8Decoder = /* @__PURE__ */ new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const lossyUtf8Decoder = /* @__PURE__ */ new TextDecoder('utf-8', { ignoreBOM: true })

// Lookup tables used by the trailing-bit canonical check and pure-JS fallbacks (e.g. Node.js 20, 22, and 24).
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const B64_CODES = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0))
// Characters outside the alphabet map to -1 (stored as 255), detected via bit 6/7 in decodeBase64url.
const B64_VALUES = /* @__PURE__ */ Uint8Array.from({ length: 128 }, (_, code) =>
  B64_ALPHABET.indexOf(String.fromCharCode(code)),
)
const HEX_TABLE = /* @__PURE__ */ Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))

/** Encodes a string as UTF-8 bytes. */
export function encodeUtf8(text: string): Bytes {
  return utf8Encoder.encode(text)
}

/** Decodes UTF-8 bytes. Throws `TypeError` on invalid UTF-8. */
export function decodeUtf8(bytes: Uint8Array | ArrayBuffer): string {
  return utf8Decoder.decode(bytes)
}

/** Decodes UTF-8 bytes, replacing invalid sequences with U+FFFD. */
export function lossyDecodeUtf8(bytes: ArrayBuffer): string {
  return lossyUtf8Decoder.decode(bytes)
}

/** Encodes bytes as unpadded base64url (RFC 4648 §5). */
export function encodeBase64url(input: Uint8Array | ArrayBuffer): string {
  const bytes = ArrayBuffer.isView(input) ? input : new Uint8Array(input)
  if (bytes.toBase64) return bytes.toBase64({ alphabet: 'base64url', omitPadding: true })

  const len = bytes.length
  const out = new Uint8Array(Math.ceil((len * 4) / 3))
  let i = 0
  let j = 0

  for (; i + 2 < len; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!
    out[j++] = B64_CODES[n >> 18]!
    out[j++] = B64_CODES[(n >> 12) & 63]!
    out[j++] = B64_CODES[(n >> 6) & 63]!
    out[j++] = B64_CODES[n & 63]!
  }

  if (i < len) {
    const n = (bytes[i]! << 16) | (i + 1 < len ? bytes[i + 1]! << 8 : 0)
    out[j++] = B64_CODES[n >> 18]!
    out[j++] = B64_CODES[(n >> 12) & 63]!
    if (i + 1 < len) out[j] = B64_CODES[(n >> 6) & 63]!
  }

  return decodeUtf8(out)
}

/** Decodes unpadded base64url, ignoring unused trailing bits. Throws `SyntaxError` on invalid input. */
export function decodeBase64url(text: string): Bytes {
  if (Uint8Array.fromBase64) {
    if (/[^A-Za-z0-9_-]/.test(text)) throw new SyntaxError('Invalid base64url string')
    return Uint8Array.fromBase64(text, { alphabet: 'base64url' })
  }

  const len = text.length
  if (len % 4 === 1) throw new SyntaxError('Invalid base64url string')

  const out = new Uint8Array(Math.floor((len * 3) / 4))
  // Pad to a multiple of 4 with 'A' (0 bits); excess writes past out.length are ignored by TypedArray.
  const padded = text + 'AAA'.slice(0, -len & 3)
  let invalid = 0

  for (let i = 0, j = 0; i < padded.length; i += 4, j += 3) {
    const c0 = padded.charCodeAt(i)
    const c1 = padded.charCodeAt(i + 1)
    const c2 = padded.charCodeAt(i + 2)
    const c3 = padded.charCodeAt(i + 3)
    const v0 = B64_VALUES[c0 & 127]!
    const v1 = B64_VALUES[c1 & 127]!
    const v2 = B64_VALUES[c2 & 127]!
    const v3 = B64_VALUES[c3 & 127]!
    invalid |= ((c0 | c1 | c2 | c3) >> 7) | ((v0 | v1 | v2 | v3) >> 6)
    out[j] = (v0 << 2) | (v1 >> 4)
    out[j + 1] = (v1 << 4) | (v2 >> 2)
    out[j + 2] = (v2 << 6) | v3
  }

  if (invalid !== 0) throw new SyntaxError('Invalid base64url string')
  return out
}

/** Decodes unpadded base64url strictly in canonical form (no padding, whitespace, or non-zero trailing bits). */
export function decodeCanonicalBase64url(text: string): Bytes | undefined {
  const rem = text.length & 3
  if (rem === 1) return undefined
  if (rem !== 0) {
    // 2 trailing chars leave 4 unused low bits (mask 0x0f); 3 trailing chars leave 2 unused low bits (mask 0x03).
    const last = text.charCodeAt(text.length - 1)
    if (last > 127) return undefined
    const val = B64_VALUES[last]!
    if (val > 63 || (val & (rem === 2 ? 0x0f : 0x03)) !== 0) return undefined
  }
  try {
    return decodeBase64url(text)
  } catch {
    return undefined
  }
}

/** Encodes bytes as lowercase hexadecimal. */
export function encodeHex(bytes: Uint8Array): string {
  if (bytes.toHex) return bytes.toHex()

  let out = ''
  for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]!]
  return out
}
