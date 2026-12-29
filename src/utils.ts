import { B64_ALPHABET, decodeBase64urlBody, decodeUtf8, encodeUtf8 } from './internal.ts'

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
  const bad = /[^A-Za-z0-9_-]/.exec(body)
  if (bad) throw new TypeError(`Invalid character ${bad[0]} in base64 string.`)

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
  let out = ''
  for (let i = 0; i < len; i += 3) {
    const n = (bytes[i]! << 16) | (i + 1 < len ? bytes[i + 1]! << 8 : 0) | (i + 2 < len ? bytes[i + 2]! : 0)
    out += B64_ALPHABET[n >> 18]! + B64_ALPHABET[(n >> 12) & 63]!
    if (i + 1 < len) out += B64_ALPHABET[(n >> 6) & 63]!
    if (i + 2 < len) out += B64_ALPHABET[n & 63]!
  }
  return out
}
