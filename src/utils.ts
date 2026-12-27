import { B64_CODES, B64_VALUES, decodeBase64urlBody, decodeUtf8, encodeUtf8 } from './internal.ts'

/** Encodes a string as UTF-8 bytes. */
export const stringToBuffer = (value: string): Uint8Array => {
  return encodeUtf8(value)
}

/** Decodes UTF-8 bytes to a string, replacing invalid sequences with U+FFFD. */
export const bufferToString = (value: Uint8Array): string => {
  return decodeUtf8(value)
}

/**
 * Decodes an unpadded (or validly `=`-padded) base64url string into a `Uint8Array`.
 * Accepts optional `=` padding and ignores unused trailing bits; do not use the encoded text as a canonical cache or
 * revocation key.
 *
 * @see https://www.rfc-editor.org/rfc/rfc4648#section-5
 */
export const base64urlDecode = (input: string): Uint8Array => {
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

  return decodeBase64urlBody(body)
}

/**
 * Encodes a `Uint8Array` or UTF-8 string into an unpadded base64url string.
 *
 * @see https://www.rfc-editor.org/rfc/rfc4648#section-5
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
