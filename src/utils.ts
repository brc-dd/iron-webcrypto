import { B64_CODES, B64_VALUES, utf8Decoder, utf8Encoder } from './internal.ts'

/**
 * Convert a string to a Uint8Array.
 * @param value The string to convert
 * @returns The Uint8Array
 */
export const stringToBuffer = (value: string): Uint8Array<ArrayBuffer> => {
  return utf8Encoder.encode(value)
}

/**
 * Convert a Uint8Array to a string.
 * @param value The Uint8Array to convert
 * @returns The string
 */
export const bufferToString = (value: Uint8Array): string => {
  return utf8Decoder.decode(value)
}

/**
 * Decode a base64url string to a Uint8Array.
 * @param input The base64url string to decode (automatically padded as necessary)
 * @returns The Uint8Array
 *
 * @see https://tools.ietf.org/html/rfc4648#section-5
 */
export const base64urlDecode = (input: string): Uint8Array<ArrayBuffer> => {
  // Strip valid trailing padding (at most two '=' when padded to a multiple of 4).
  let end = input.length
  if (end > 0 && end % 4 === 0 && input.charCodeAt(end - 1) === 61) {
    end--
    if (end > 0 && input.charCodeAt(end - 1) === 61) end--
  }

  const len = end
  if (len % 4 === 1) throw new TypeError('Invalid base64 string length.')

  const body = end === input.length ? input : input.slice(0, end)
  for (let i = 0; i < len; i++) {
    const code = body.charCodeAt(i)
    if (code > 127 || B64_VALUES[code]! > 63) {
      throw new TypeError(`Invalid character ${body[i]} in base64 string.`)
    }
  }

  if (Uint8Array.fromBase64) {
    return Uint8Array.fromBase64(body, { alphabet: 'base64url' })
  }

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

/**
 * Encode a Uint8Array or string to a base64url string.
 * @param input The Uint8Array or string to encode
 * @returns The base64url string (without padding)
 *
 * @see https://tools.ietf.org/html/rfc4648#section-5
 */
export const base64urlEncode = (input: Uint8Array | string): string => {
  const bytes = typeof input === 'string' ? stringToBuffer(input) : input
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

  return bufferToString(out)
}
