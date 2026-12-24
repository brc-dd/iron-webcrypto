/** `Uint8Array` backed by a non-shared `ArrayBuffer`, as required by WebCrypto. */
export type Bytes = Uint8Array<ArrayBuffer>

export const utf8Encoder: TextEncoder = /* @__PURE__ */ new TextEncoder()
export const utf8Decoder: TextDecoder = /* @__PURE__ */ new TextDecoder()
const utf8FatalDecoder: TextDecoder = /* @__PURE__ */ new TextDecoder('utf-8', { fatal: true })

export const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
export const B64_CODES: Uint8Array = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0))
export const B64_VALUES: Uint8Array = /* @__PURE__ */ Uint8Array.from({ length: 128 }, (_, code) =>
  B64_ALPHABET.indexOf(String.fromCharCode(code)),
)
const HEX_TABLE: string[] = /* @__PURE__ */ Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))

/** ES2020-compatible own-property check. */
export function hasOwn(obj: object, key: PropertyKey): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

/** Decodes UTF-8 bytes strictly, throwing `TypeError` on invalid UTF-8 sequences. */
export function decodeUtf8Fatal(bytes: Uint8Array | ArrayBuffer): string {
  return utf8FatalDecoder.decode(bytes)
}

/** Encodes bytes as lowercase hexadecimal. */
export function encodeHex(input: Uint8Array | ArrayBuffer): string {
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input
  if (bytes.toHex) return bytes.toHex()

  let out = ''
  for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]!]
  return out
}

/** Decodes unpadded base64url strictly in canonical form (no padding, whitespace, or non-zero trailing bits). */
export function decodeCanonicalBase64url(text: string): Bytes | undefined {
  const len = text.length
  const rem = len & 3
  if (rem === 1) return undefined
  if (rem !== 0) {
    const last = text.charCodeAt(len - 1)
    if (last > 127) return undefined
    const val = B64_VALUES[last]!
    if (val > 63 || (val & (rem === 2 ? 0x0f : 0x03)) !== 0) return undefined
  }
  if (Uint8Array.fromBase64) {
    if (/[^A-Za-z0-9_-]/.test(text)) return undefined
    try {
      return Uint8Array.fromBase64(text, { alphabet: 'base64url' })
    } catch {
      return undefined
    }
  }

  const out = new Uint8Array(Math.floor((len * 3) / 4))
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

  return invalid === 0 ? out : undefined
}

/** Compares two byte arrays in constant time (after verifying equal lengths). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

/** Returns `true` for non-null objects excluding arrays, typed arrays, DataViews, and ArrayBuffers. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    !ArrayBuffer.isView(value) &&
    !(value instanceof Uint8Array) &&
    !(value instanceof ArrayBuffer)
  )
}

let typedArrayTag: ((this: unknown) => unknown) | undefined

/** Returns a fresh `ArrayBuffer`-backed copy of a `Uint8Array`, or `undefined` for any other value. */
export function copyBytes(value: unknown): Bytes | undefined {
  if (!(value instanceof Uint8Array)) return undefined
  // %TypedArray%[Symbol.toStringTag] reads an internal slot, rejecting swapped prototypes and Proxies.
  if (!typedArrayTag) {
    // oxlint-disable-next-line typescript/unbound-method -- invoked with .call(value) below
    typedArrayTag = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      Symbol.toStringTag,
    )!.get!
  }
  if (typedArrayTag.call(value) !== 'Uint8Array') return undefined
  try {
    return new Uint8Array(value)
  } catch {
    return undefined
  }
}
