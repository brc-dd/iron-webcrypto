/** A `Uint8Array` backed by a dedicated `ArrayBuffer`, matching WebCrypto's input type. */
export type Bytes = Uint8Array<ArrayBuffer>

const utf8Encoder = /* @__PURE__ */ new TextEncoder()
const utf8Decoder = /* @__PURE__ */ new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

// Pure-JS fallbacks for runtimes without native Uint8Array base64/hex methods (Node 22 & 24).
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const B64_CODES = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0))
// Invalid ASCII codes store -1 -> 255 in Uint8Array, setting bit 6/7 for branchless validation.
const B64_VALUES = /* @__PURE__ */ Uint8Array.from(
  { length: 128 },
  (_, code) => B64_ALPHABET.indexOf(String.fromCharCode(code)),
)
const HEX_BYTES = /* @__PURE__ */ Array.from({ length: 256 }, (_, b) => b.toString(16).padStart(2, '0'))

/** Encodes a string as UTF-8 bytes. */
export function encodeUtf8(text: string): Bytes {
  return utf8Encoder.encode(text)
}

/** Decodes strict UTF-8 bytes without stripping a leading BOM. Throws `TypeError` on invalid UTF-8. */
export function decodeUtf8(bytes: Uint8Array): string {
  return utf8Decoder.decode(bytes)
}

/** Encodes bytes as unpadded base64url. */
export function encodeBase64url(bytes: Uint8Array): string {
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

/** Decodes base64url text, ignoring unused trailing bits. Throws `SyntaxError` on invalid input. */
export function decodeBase64url(text: string): Bytes {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(text, { alphabet: 'base64url' })

  const len = text.length
  if (len % 4 === 1) throw new SyntaxError('Invalid base64url string')

  const out = new Uint8Array(Math.floor((len * 3) / 4))
  // Pad to a multiple of 4 with 'A' (zero bits); TypedArray ignores writes past `out.length`.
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

/** Decodes unpadded base64url only when `text` is the unique canonical encoding of its bytes. */
export function decodeCanonicalBase64url(text: string): Bytes | undefined {
  try {
    const bytes = decodeBase64url(text)
    if (encodeBase64url(bytes) === text) return bytes
  } catch {
    // Not valid base64url.
  }
  return undefined
}

/** Encodes bytes as lowercase hexadecimal. */
export function encodeHex(bytes: Uint8Array): string {
  if (bytes.toHex) return bytes.toHex()

  let out = ''
  for (let i = 0; i < bytes.length; i++) out += HEX_BYTES[bytes[i]!]
  return out
}

/** Concatenates byte arrays into a newly allocated buffer. */
export function concat(...parts: Uint8Array[]): Bytes {
  let total = 0
  for (const part of parts) total += part.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}
