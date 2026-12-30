/** `Uint8Array` backed by a non-shared `ArrayBuffer`, as required by WebCrypto. */
export type Bytes = Uint8Array<ArrayBuffer>

// Instantiated lazily so importing succeeds where TextEncoder/TextDecoder are unavailable.
let utf8Encoder: TextEncoder | undefined
let utf8Decoder: TextDecoder | undefined
let utf8LossyDecoder: TextDecoder | undefined

// Lookup tables for the canonical trailing-bit check and pure-JS fallbacks (Node.js 14–24).
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const B64_CODES: Uint8Array = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0))
// Disallowed ASCII chars map to -1 (255 in Uint8Array), caught branchlessly via `invalid < 64`.
const B64_VALUES: Uint8Array = /* @__PURE__ */ Uint8Array.from({ length: 128 }, (_, code) =>
  B64_ALPHABET.indexOf(String.fromCharCode(code)),
)
const HEX_TABLE: string[] = /* @__PURE__ */ Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))

const B64URL_ENCODE_OPTS = { alphabet: 'base64url', omitPadding: true } as const
const B64URL_DECODE_OPTS = { alphabet: 'base64url' } as const
// `Uint8Array.fromBase64` allows ASCII whitespace and `=`; rejecting them leaves exact unpadded base64url.
const B64URL_DISALLOWED = /[=\t\n\f\r ]/

export function encodeUtf8(text: string): Bytes {
  if (!utf8Encoder) utf8Encoder = new TextEncoder()
  return utf8Encoder.encode(text)
}

/** Decodes UTF-8 bytes strictly where `fatal` is supported, without stripping a leading BOM. */
export function decodeUtf8(bytes: Uint8Array | ArrayBuffer): string {
  if (!utf8Decoder) {
    try {
      utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    } catch {
      utf8Decoder = new TextDecoder('utf-8', { ignoreBOM: true })
    }
  }
  return utf8Decoder.decode(bytes)
}

/** Decodes UTF-8 bytes lossily without stripping a leading BOM (replaces invalid sequences with U+FFFD). */
export function decodeUtf8Lossy(bytes: Uint8Array | ArrayBuffer): string {
  if (!utf8LossyDecoder) utf8LossyDecoder = new TextDecoder('utf-8', { ignoreBOM: true })
  return utf8LossyDecoder.decode(bytes)
}

/** Checks that a string contains no unpaired UTF-16 surrogates (Node.js 14-compatible fallback). */
export function isWellFormedString(value: string): boolean {
  if (value.isWellFormed) return value.isWellFormed()
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdfff) {
      if (code > 0xdbff || i + 1 >= value.length) return false
      const next = value.charCodeAt(++i)
      if (next < 0xdc00 || next > 0xdfff) return false
    }
  }
  return true
}

/** Encodes bytes as unpadded base64url (RFC 4648 §5). */
export function encodeBase64url(bytes: Uint8Array): string {
  if (bytes.toBase64) return bytes.toBase64(B64URL_ENCODE_OPTS)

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

  return decodeUtf8Lossy(out)
}

/** Decodes unpadded base64url strictly in canonical form (no padding, whitespace, or non-zero trailing bits). */
export function decodeCanonicalBase64url(text: string): Bytes | undefined {
  const rem = text.length & 3
  if (rem === 1) return undefined
  if (rem !== 0) {
    // 2 trailing chars leave 4 unused low bits (0x0f); 3 trailing chars leave 2 unused low bits (0x03).
    const last = text.charCodeAt(text.length - 1)
    if (last > 127) return undefined
    const val = B64_VALUES[last]!
    if (val > 63 || (val & (rem === 2 ? 0x0f : 0x03)) !== 0) return undefined
  }
  return tryDecodeBase64url(text)
}

/** Encodes bytes as lowercase hexadecimal. */
export function encodeHex(bytes: Uint8Array): string {
  if (bytes.toHex) return bytes.toHex()

  let out = ''
  for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]!]
  return out
}

/** Compares two byte arrays in constant time (after verifying equal lengths). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

/** Decodes unpadded base64url without throwing, or returns `undefined` on invalid input. */
export function tryDecodeBase64url(text: string): Bytes | undefined {
  const len = text.length
  const rem = len & 3
  if (rem === 1) return undefined

  // Short strings (IVs, tags) decode faster in JS than crossing into native `Uint8Array.fromBase64`.
  if (len > 96 && Uint8Array.fromBase64) {
    if (B64URL_DISALLOWED.test(text)) return undefined
    try {
      return Uint8Array.fromBase64(text, B64URL_DECODE_OPTS)
    } catch {
      return undefined
    }
  }

  const out = new Uint8Array(Math.floor((len * 3) / 4))
  const mainEnd = len - rem
  // `highBits < 128` catches non-ASCII chars whose low 7 bits alias ASCII; `invalid < 64` catches disallowed ASCII.
  let highBits = 0
  let invalid = 0
  let i = 0
  let j = 0

  for (; i < mainEnd; i += 4, j += 3) {
    const c0 = text.charCodeAt(i)
    const c1 = text.charCodeAt(i + 1)
    const c2 = text.charCodeAt(i + 2)
    const c3 = text.charCodeAt(i + 3)
    highBits |= c0 | c1 | c2 | c3
    const v0 = B64_VALUES[c0 & 127]!
    const v1 = B64_VALUES[c1 & 127]!
    const v2 = B64_VALUES[c2 & 127]!
    const v3 = B64_VALUES[c3 & 127]!
    invalid |= v0 | v1 | v2 | v3
    out[j] = (v0 << 2) | (v1 >> 4)
    out[j + 1] = (v1 << 4) | (v2 >> 2)
    out[j + 2] = (v2 << 6) | v3
  }

  if (rem === 2) {
    const c0 = text.charCodeAt(i)
    const c1 = text.charCodeAt(i + 1)
    highBits |= c0 | c1
    const v0 = B64_VALUES[c0 & 127]!
    const v1 = B64_VALUES[c1 & 127]!
    invalid |= v0 | v1
    out[j] = (v0 << 2) | (v1 >> 4)
  } else if (rem === 3) {
    const c0 = text.charCodeAt(i)
    const c1 = text.charCodeAt(i + 1)
    const c2 = text.charCodeAt(i + 2)
    highBits |= c0 | c1 | c2
    const v0 = B64_VALUES[c0 & 127]!
    const v1 = B64_VALUES[c1 & 127]!
    const v2 = B64_VALUES[c2 & 127]!
    invalid |= v0 | v1 | v2
    out[j] = (v0 << 2) | (v1 >> 4)
    out[j + 1] = (v1 << 4) | (v2 >> 2)
  }

  return invalid < 64 && highBits < 128 ? out : undefined
}

export function findInvalidBase64urlIndex(text: string): number {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i)
    if (code > 127 || B64_VALUES[code]! > 63) return i
  }
  return -1
}
