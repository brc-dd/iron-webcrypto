import { base64ToUint8Array, uint8ArrayToBase64 } from 'uint8array-extras'
import { IronError } from './errors.ts'

/** Bytes on a buffer of their own, which is the form WebCrypto takes. */
export type Bytes = Uint8Array<ArrayBuffer>

const encoder = /* @__PURE__ */ new TextEncoder()

export function encodeUtf8(text: string): Bytes {
  return encoder.encode(text)
}

/** Unpadded base64url. */
export function encodeBase64url(bytes: Uint8Array): string {
  if (bytes.toBase64) return bytes.toBase64({ alphabet: 'base64url', omitPadding: true })
  return uint8ArrayToBase64(bytes, { urlSafe: true })
}

/** Not strict: the unused bits of the last character are ignored, as the runtime's own decoder ignores them. */
export function decodeBase64url(text: string): Bytes {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(text, { alphabet: 'base64url' })
  return base64ToUint8Array(text)
}

/**
 * The bytes of a value that a caller gives as text or as bytes. Text is taken as UTF-8, and bytes are copied, so that
 * a later change to the caller's array has no effect.
 */
export function toBytes(value: string | Uint8Array, name: string): Bytes {
  if (typeof value === 'string') return encodeUtf8(value)
  if (value instanceof Uint8Array) return new Uint8Array(value)
  throw new IronError('OPTIONS', `${name} must be a string or a Uint8Array`)
}
