import { decodeUtf8, encodeUtf8 } from './encoding.ts'

/** Turns a value into the bytes that are sealed, and back. */
export interface Codec {
  /** Returns the bytes to seal, or throws for a value that it cannot represent. */
  encode(value: unknown): Uint8Array
  /** Returns the value of a payload. It is only ever given a payload that has been authenticated. */
  decode(payload: Uint8Array<ArrayBuffer>): unknown
}

/**
 * The default codec. It refuses a value that JSON cannot represent exactly, such as `NaN`, a `Date`, a `Map` or an
 * `undefined` in an array, where `JSON.stringify` would change it without a word. A property whose value is
 * `undefined` is left out.
 */
export const json: Codec = {
  encode(value) {
    return encodeUtf8(stringifyStrict(value))
  },
  decode(payload) {
    return JSON.parse(decodeUtf8(payload))
  },
}

export function stringifyStrict(value: unknown): string {
  if (!isJson(value)) throw new TypeError('The value is not JSON serializable')
  return JSON.stringify(value)
}

function isJson(value: unknown, seen = new WeakSet<object>()): boolean {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true
  if (typeof value === 'number') return Number.isFinite(value)
  if (typeof value !== 'object') return false

  // An object met before is shared, which is fine, or circular, which JSON.stringify refuses.
  if (seen.has(value)) return true
  seen.add(value)

  if (Array.isArray(value)) {
    for (const item of value) if (!isJson(item, seen)) return false
    return true
  }

  const prototype = Object.getPrototypeOf(value)
  if (prototype !== null && prototype !== Object.prototype) return false

  // JSON.stringify leaves out a symbol key and a property that is not enumerable.
  const keys = Object.keys(value)
  if (keys.length !== Reflect.ownKeys(value).length) return false
  return keys.every((key) => {
    const property = (value as Record<string, unknown>)[key]
    return property === undefined || isJson(property, seen)
  })
}
