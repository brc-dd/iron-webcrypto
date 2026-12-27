/** `Uint8Array` backed by a non-shared `ArrayBuffer`, as required by WebCrypto. */
export type Bytes = Uint8Array<ArrayBuffer>

let utf8Encoder: TextEncoder | undefined
let utf8Decoder: TextDecoder | undefined
let utf8FatalDecoder: TextDecoder | undefined

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
export const B64_CODES: Uint8Array = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0))
export const B64_VALUES: Uint8Array = /* @__PURE__ */ Uint8Array.from({ length: 128 }, (_, code) =>
  B64_ALPHABET.indexOf(String.fromCharCode(code)),
)
const HEX_TABLE: string[] = /* @__PURE__ */ Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))

/** Own-property check compatible with Node.js 14 (pre-`Object.hasOwn`). */
export function hasOwn(obj: object, key: PropertyKey): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

/** Encodes a string as UTF-8. Instantiated lazily so importing succeeds where `TextEncoder` is unavailable. */
export function encodeUtf8(text: string): Bytes {
  if (!utf8Encoder) utf8Encoder = new TextEncoder()
  return utf8Encoder.encode(text)
}

/** Decodes UTF-8 bytes without stripping a leading BOM, replacing invalid sequences with U+FFFD. */
export function decodeUtf8(bytes: Uint8Array | ArrayBuffer): string {
  if (!utf8Decoder) utf8Decoder = new TextDecoder('utf-8', { ignoreBOM: true })
  return utf8Decoder.decode(bytes)
}

/** Decodes UTF-8 bytes strictly without stripping a leading BOM, throwing `TypeError` on invalid sequences where `fatal` is supported. */
export function decodeUtf8Fatal(bytes: Uint8Array | ArrayBuffer): string {
  if (!utf8FatalDecoder) {
    try {
      utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    } catch {
      utf8FatalDecoder = new TextDecoder('utf-8', { ignoreBOM: true })
    }
  }
  return utf8FatalDecoder.decode(bytes)
}

/** Returns `true` when `value` contains no unpaired UTF-16 surrogates. */
export function isWellFormedString(value: string): boolean {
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

/** Compares two byte arrays in constant time (after verifying equal lengths). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

/** Encodes bytes as lowercase hexadecimal. */
export function encodeHex(bytes: Uint8Array): string {
  if (bytes.toHex) return bytes.toHex()

  let out = ''
  for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]!]
  return out
}

/** Decodes an already-validated unpadded base64url string (`len % 4 !== 1`, alphabet `[A-Za-z0-9_-]`). */
export function decodeBase64urlBody(body: string): Bytes {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(body, { alphabet: 'base64url' })

  const len = body.length
  const out = new Uint8Array(Math.floor((len * 3) / 4))
  const padded = body + 'AAA'.slice(0, -len & 3)
  for (let i = 0, j = 0; i < padded.length; i += 4, j += 3) {
    const v0 = B64_VALUES[padded.charCodeAt(i)]!
    const v1 = B64_VALUES[padded.charCodeAt(i + 1)]!
    const v2 = B64_VALUES[padded.charCodeAt(i + 2)]!
    const v3 = B64_VALUES[padded.charCodeAt(i + 3)]!
    out[j] = (v0 << 2) | (v1 >> 4)
    out[j + 1] = (v1 << 4) | (v2 >> 2)
    out[j + 2] = (v2 << 6) | v3
  }
  return out
}

/** Decodes unpadded base64url strictly in canonical form (no padding, whitespace, or non-zero trailing bits). */
export function decodeCanonicalBase64url(text: string): Bytes | undefined {
  const len = text.length
  const rem = len & 3
  if (rem === 1 || /[^A-Za-z0-9_-]/.test(text)) return undefined
  if (rem !== 0) {
    const val = B64_VALUES[text.charCodeAt(len - 1)]!
    if ((val & (rem === 2 ? 0x0f : 0x03)) !== 0) return undefined
  }
  return decodeBase64urlBody(text)
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    !ArrayBuffer.isView(value) &&
    !(value instanceof ArrayBuffer)
  )
}

/** Returns a fresh `ArrayBuffer`-backed copy of a `Uint8Array`, or `undefined` for any other value. */
export function copyBytes(value: unknown): Bytes | undefined {
  if (!(value instanceof Uint8Array)) return undefined
  try {
    return new Uint8Array(value)
  } catch {
    // Rejects detached and out-of-bounds resizable ArrayBuffer views.
    return undefined
  }
}
