/** `Uint8Array` backed by a non-shared `ArrayBuffer`, as required by WebCrypto. */
export type Bytes = Uint8Array<ArrayBuffer>

// Instantiated lazily so importing succeeds where TextEncoder/TextDecoder are unavailable.
let utf8Encoder: TextEncoder | undefined
let utf8Decoder: TextDecoder | undefined
let utf8FatalDecoder: TextDecoder | undefined

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
export const B64_CODES: Uint8Array = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0))
export const B64_VALUES: Uint8Array = /* @__PURE__ */ Uint8Array.from({ length: 128 }, (_, code) =>
  B64_ALPHABET.indexOf(String.fromCharCode(code)),
)
const HEX_TABLE: string[] = /* @__PURE__ */ Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))
const B64URL_DECODE_OPTS = { alphabet: 'base64url' } as const
// `Uint8Array.fromBase64` allows ASCII whitespace and `=`; rejecting them leaves exact unpadded base64url.
const B64URL_DISALLOWED = /[=\t\n\f\r ]/

/** Node.js 14-compatible `Object.hasOwn`. */
export function hasOwn(obj: object, key: PropertyKey): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

/** Encodes a string as UTF-8 bytes. */
export function encodeUtf8(text: string): Bytes {
  if (!utf8Encoder) utf8Encoder = new TextEncoder()
  return utf8Encoder.encode(text)
}

/** Decodes UTF-8 bytes lossily, preserving any leading BOM. */
export function decodeUtf8(bytes: Uint8Array | ArrayBuffer): string {
  if (!utf8Decoder) utf8Decoder = new TextDecoder('utf-8', { ignoreBOM: true })
  return utf8Decoder.decode(bytes)
}

/** Decodes UTF-8 bytes strictly where `fatal` is supported, preserving any leading BOM. */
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

/** Checks that a string contains no unpaired UTF-16 surrogates. */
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

/** Compares two byte arrays of equal length in constant time. */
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

/** Decodes a validated unpadded base64url string. */
export function decodeBase64urlBody(body: string): Bytes {
  const len = body.length
  if (len > 96 && Uint8Array.fromBase64) return Uint8Array.fromBase64(body, B64URL_DECODE_OPTS)

  const rem = len & 3
  const mainEnd = len - rem
  const out = new Uint8Array(Math.floor((len * 3) / 4))
  let i = 0
  let j = 0
  for (; i < mainEnd; i += 4, j += 3) {
    const v0 = B64_VALUES[body.charCodeAt(i)]!
    const v1 = B64_VALUES[body.charCodeAt(i + 1)]!
    const v2 = B64_VALUES[body.charCodeAt(i + 2)]!
    const v3 = B64_VALUES[body.charCodeAt(i + 3)]!
    out[j] = (v0 << 2) | (v1 >> 4)
    out[j + 1] = (v1 << 4) | (v2 >> 2)
    out[j + 2] = (v2 << 6) | v3
  }
  if (rem === 2) {
    out[j] = (B64_VALUES[body.charCodeAt(i)]! << 2) | (B64_VALUES[body.charCodeAt(i + 1)]! >> 4)
  } else if (rem === 3) {
    const v1 = B64_VALUES[body.charCodeAt(i + 1)]!
    out[j] = (B64_VALUES[body.charCodeAt(i)]! << 2) | (v1 >> 4)
    out[j + 1] = (v1 << 4) | (B64_VALUES[body.charCodeAt(i + 2)]! >> 2)
  }
  return out
}

/** Decodes unpadded base64url without throwing, or returns `undefined` on invalid input. */
function tryDecodeBase64url(text: string): Bytes | undefined {
  const len = text.length
  const rem = len & 3
  if (rem === 1) return undefined

  // Short strings (nonces, IVs, tags) decode faster in JS than crossing into `Uint8Array.fromBase64`.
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

/** Decodes canonical unpadded base64url (no padding, whitespace, or non-zero trailing bits). */
export function decodeCanonicalBase64url(text: string): Bytes | undefined {
  const rem = text.length & 3
  if (rem === 1) return undefined
  if (rem !== 0) {
    const last = text.charCodeAt(text.length - 1)
    if (last > 127) return undefined
    const val = B64_VALUES[last]!
    if (val > 63 || (val & (rem === 2 ? 0x0f : 0x03)) !== 0) return undefined
  }
  return tryDecodeBase64url(text)
}

const typedArrayTagDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(
  /* @__PURE__ */ Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)
const arrayBufferByteLengthDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength')

function isArrayBuffer(value: unknown): boolean {
  if (value instanceof ArrayBuffer) return true
  if (Object.prototype.toString.call(value) !== '[object ArrayBuffer]') return false
  try {
    arrayBufferByteLengthDesc?.get?.call(value)
    return true
  } catch {
    return false
  }
}

/** Realm-independent `Uint8Array` check. */
export function isUint8Array(value: unknown): value is Uint8Array {
  if (value instanceof Uint8Array) return true
  return ArrayBuffer.isView(value) && typedArrayTagDesc?.get?.call(value) === 'Uint8Array'
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    !ArrayBuffer.isView(value) &&
    !isArrayBuffer(value)
  )
}

/** Returns a fresh `ArrayBuffer`-backed copy of a `Uint8Array`, or `undefined` for any other value. */
export function copyBytes(value: unknown): Bytes | undefined {
  if (!isUint8Array(value)) return undefined
  try {
    return new Uint8Array(value)
  } catch {
    // Rejects detached and out-of-bounds resizable ArrayBuffer views.
    return undefined
  }
}
