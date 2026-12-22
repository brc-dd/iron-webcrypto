import { type Bytes, encodeUtf8 } from './encoding.ts'

export const MAX_UINT32 = 0xffff_ffff

/** Returns `RangeError` when the value has the right JS type but an invalid value, otherwise `TypeError`. */
export function argError(rightType: boolean, message: string): TypeError | RangeError {
  return new (rightType ? RangeError : TypeError)(message)
}

/** Returns a type/range error for a value that failed a string-name check. */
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

/** Returns `true` for non-null objects excluding arrays, typed-array/DataView views, and `ArrayBuffer`s. */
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

/** Normalizes a single item or array into a fresh dense array, reading each index at most once. */
export function toList<T>(value: T | readonly T[]): T[] {
  if (!Array.isArray(value)) return [value as T]
  return Array.from({ length: value.length }, (_, i) => value[i] as T)
}

let typedArrayTag: ((this: unknown) => unknown) | undefined

/** Returns a fresh `ArrayBuffer`-backed copy of a `Uint8Array`, or `undefined` for any other value. */
export function copyBytes(value: unknown): Bytes | undefined {
  if (!(value instanceof Uint8Array)) return undefined
  // %TypedArray%[Symbol.toStringTag] reads an internal slot, rejecting swapped prototypes and Proxies.
  // oxlint-disable-next-line typescript/unbound-method -- invoked with .call(value) below
  typedArrayTag ??= Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
  )!.get!
  if (typedArrayTag.call(value) !== 'Uint8Array') return undefined
  try {
    return new Uint8Array(value)
  } catch {
    // Rejects detached and out-of-bounds resizable ArrayBuffer views.
    return undefined
  }
}

/** Copies a `Uint8Array` or UTF-8-encodes a well-formed string. */
export function toBytes(value: unknown, name: string, expected = 'a string or Uint8Array'): Bytes {
  if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new RangeError(`${name} must be well-formed Unicode`)
    return encodeUtf8(value)
  }
  const bytes = copyBytes(value)
  if (!bytes) throw new TypeError(`${name} must be ${expected}`)
  return bytes
}

/** Asserts that `value` is a safe integer within `[min, max]`. */
export function assertInt(value: unknown, min: number, max: number, message: string): asserts value is number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max) return
  throw argError(typeof value === 'number', message)
}

/** Asserts that `value` is a non-negative safe integer. */
export function assertNonNegativeInt(value: unknown, name: string): asserts value is number {
  assertInt(value, 0, Number.MAX_SAFE_INTEGER, `${name} must be a non-negative integer, got ${formatValue(value)}`)
}

/** Asserts that `value` is an integer within `[min, max]` (typically a WebCrypto uint32 parameter). */
export function assertRangeInt(value: unknown, min: number, max: number, name: string): asserts value is number {
  assertInt(value, min, max, `${name} must be an integer between ${min} and ${max}, got ${formatValue(value)}`)
}
