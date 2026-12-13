import { type Bytes, encodeUtf8 } from './encoding.ts'

/** Returns `RangeError` when the value has the right JS type but an invalid value, otherwise `TypeError`. */
export function argError(rightType: boolean, message: string): TypeError | RangeError {
  return new (rightType ? RangeError : TypeError)(message)
}

/** Formats a non-secret value safely for error messages without invoking caller methods. */
export function formatValue(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(value.length > 40 ? `${value.slice(0, 40)}...` : value)
  if (typeof value === 'number' || typeof value === 'boolean' || value == null) return String(value)
  if (Array.isArray(value)) return 'an array'
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`
}

/** True for non-null objects other than arrays and typed-array/DataView views. */
export function isObject(value: unknown): value is object {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !ArrayBuffer.isView(value)
}

/** Normalizes a single value or array into a dense array, reading each index once so holes become `undefined`. */
export function asList<T>(value: T | readonly T[]): T[] {
  if (!Array.isArray(value)) return [value as T]
  return Array.from({ length: value.length }, (_, i) => value[i] as T)
}

/** Copies a readable `Uint8Array` onto a fresh buffer, returning `undefined` for non-bytes, proxies, or detached views. */
export function copyBytes(value: unknown): Bytes | undefined {
  try {
    if (value instanceof Uint8Array) return new Uint8Array(value)
  } catch {
    // Rejects proxies of Uint8Array and views backed by detached buffers.
  }
  return undefined
}

/** Converts well-formed UTF-8 text or a `Uint8Array` into an owned byte copy. */
export function toBytes(value: string | Uint8Array, name: string, expected = 'a string or a Uint8Array'): Bytes {
  if (typeof value === 'string') {
    // TextEncoder replaces lone surrogates with U+FFFD, which would collapse distinct strings to identical bytes.
    if (!value.isWellFormed()) throw new RangeError(`${name} must be well-formed Unicode`)
    return encodeUtf8(value)
  }
  const bytes = copyBytes(value)
  if (!bytes) throw new TypeError(`${name} must be ${expected}`)
  return bytes
}

/** Validates a safe integer within `[min, max]`, throwing `TypeError` for non-numbers and `RangeError` otherwise. */
export function requireInt(value: unknown, min: number, max: number, message: string): number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max) return value
  throw argError(typeof value === 'number', message)
}

/** Validates a positive safe integer (`>= 1`). */
export function requirePosInt(value: unknown, name: string): number {
  return requireInt(value, 1, Number.MAX_SAFE_INTEGER, `${name} must be a positive integer, not ${formatValue(value)}`)
}

/** Validates an optional non-negative safe integer (`>= 0`), returning `fallback` when `undefined`. */
export function requireNonNegInt(value: number | undefined, name: string, fallback: number): number {
  if (value === undefined) return fallback
  return requireInt(
    value,
    0,
    Number.MAX_SAFE_INTEGER,
    `${name} must be a non-negative integer, not ${formatValue(value)}`,
  )
}
