import {
  decodeUtf8Lossy,
  encodeBase64url,
  encodeUtf8,
  findInvalidBase64urlIndex,
  tryDecodeBase64url,
} from './encoding.ts'

/** Encodes a string as UTF-8 bytes. */
export function stringToBuffer(value: string): Uint8Array {
  return encodeUtf8(value)
}

/** Decodes UTF-8 bytes to a string, preserving any leading BOM and replacing invalid sequences with U+FFFD. */
export function bufferToString(value: Uint8Array): string {
  return decodeUtf8Lossy(value)
}

/**
 * Decodes an unpadded (or validly `=`-padded) base64url string into bytes (RFC 4648 §5).
 * Ignores unused trailing bits, so multiple encoded strings can decode to the same bytes.
 */
export function base64urlDecode(input: string): Uint8Array {
  // Strip valid trailing padding (at most two `=` when padded to a multiple of 4).
  let end = input.length
  if (end > 0 && end % 4 === 0 && input.charCodeAt(end - 1) === 61) {
    end--
    if (end > 0 && input.charCodeAt(end - 1) === 61) end--
  }

  if (end % 4 === 1) throw new TypeError('Invalid base64 string length.')

  const body = end === input.length ? input : input.slice(0, end)
  const out = tryDecodeBase64url(body)
  if (out) return out

  const badIndex = findInvalidBase64urlIndex(body)
  if (badIndex !== -1) throw new TypeError(`Invalid character ${body[badIndex]} in base64 string.`)

  throw new TypeError('Invalid base64 string.')
}

/** Encodes a `Uint8Array` or UTF-8 string into an unpadded base64url string (RFC 4648 §5). */
export function base64urlEncode(input: Uint8Array | string): string {
  return encodeBase64url(typeof input === 'string' ? encodeUtf8(input) : input)
}
