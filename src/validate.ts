import { type Bytes, encodeUtf8, isWellFormedString } from './encoding.ts'

export const MAX_UINT32 = 0xffff_ffff

// Intrinsic getters for cross-realm brand checks without reading `Symbol.toStringTag` on ordinary objects/proxies.
const typedArrayTagDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(
  /* @__PURE__ */ Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)
const arrayBufferByteLengthDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength')

/** Node.js 14-compatible `Object.hasOwn`. */
export function hasOwn(obj: object, key: PropertyKey): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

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

export function toDataBytes(data: Uint8Array | string): Bytes {
  if (typeof data === 'string') {
    if (!isWellFormedString(data)) throw new TypeError('Data must be a well-formed string')
    return encodeUtf8(data)
  }
  const bytes = copyBytes(data)
  if (!bytes) throw new TypeError('Data must be a string or Uint8Array')
  return bytes
}

export function readClock(offset: unknown): number {
  if (offset == null) return Date.now()
  if (typeof offset !== 'number' || !Number.isFinite(offset)) throw new Error('Bad options: localtimeOffsetMsec')
  return Math.floor(Date.now() + offset)
}

function isArrayBuffer(value: unknown): boolean {
  if (value instanceof ArrayBuffer) return true
  // Skip plain and null-prototype objects so ordinary objects never throw or trigger Proxy traps.
  const proto = Object.getPrototypeOf(value) as object | null
  if (proto === Object.prototype || proto === null) return false
  try {
    arrayBufferByteLengthDesc?.get?.call(value)
    return true
  } catch {
    return false
  }
}
