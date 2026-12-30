import { type Bytes, encodeUtf8 } from './encoding.ts'

export const MAX_UINT32 = 0xffff_ffff

// Intrinsic getters for cross-realm brand checks without reading `Symbol.toStringTag` on ordinary objects/proxies.
const typedArrayTagDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(
  /* @__PURE__ */ Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)
const arrayBufferByteLengthDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength')

/** Returns `RangeError` when the value has the right JS type but an invalid value, otherwise `TypeError`. */
export function argError(rightType: boolean, message: string): TypeError | RangeError {
  return new (rightType ? RangeError : TypeError)(message)
}

export function nameError(value: unknown, rule: string): TypeError | RangeError {
  return argError(typeof value === 'string', `${rule}, got ${formatValue(value)}`)
}

/** Safely formats a non-secret value for error messages without invoking `toString` or `valueOf`. */
export function formatValue(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(value.length > 40 ? `${value.slice(0, 40)}...` : value)
  if (typeof value === 'number' || typeof value === 'boolean' || value == null) return String(value)
  if (Array.isArray(value)) return 'an array'
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`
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

/** Normalizes a single item or array into a fresh dense array, reading each index at most once. */
export function toList<T>(value: T | readonly T[]): T[] {
  if (!Array.isArray(value)) return [value as T]
  const len = value.length
  const out: T[] = []
  for (let i = 0; i < len; i++) out.push(value[i] as T)
  return out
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

export function toBytes(value: unknown, name: string, expected = 'a string or Uint8Array'): Bytes {
  if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new RangeError(`${name} must be well-formed Unicode`)
    return encodeUtf8(value)
  }
  const bytes = copyBytes(value)
  if (!bytes) throw new TypeError(`${name} must be ${expected}`)
  return bytes
}

export function assertInt(value: unknown, min: number, max: number, message: string): asserts value is number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max) return
  throw argError(typeof value === 'number', message)
}

export function assertNonNegativeInt(value: unknown, name: string): asserts value is number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return
  throw argError(typeof value === 'number', `${name} must be a non-negative integer, got ${formatValue(value)}`)
}

export function assertRangeInt(value: unknown, min: number, max: number, name: string): asserts value is number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max) return
  throw argError(
    typeof value === 'number',
    `${name} must be an integer between ${min} and ${max}, got ${formatValue(value)}`,
  )
}

function isUint8Array(value: unknown): value is Uint8Array {
  if (value instanceof Uint8Array) return true
  return ArrayBuffer.isView(value) && typedArrayTagDesc?.get?.call(value) === 'Uint8Array'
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
