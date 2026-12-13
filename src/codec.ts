import { decodeUtf8, encodeUtf8 } from './encoding.ts'

/** Serializes values into bytes to be sealed and deserializes authenticated payloads back. */
export interface Codec {
  /** Encodes `value` into bytes, or throws if it cannot be represented. */
  encode(value: unknown): Uint8Array
  /** Decodes an authenticated payload back into a value. */
  decode(payload: Uint8Array<ArrayBuffer>): unknown
}

/**
 * Default strict JSON codec.
 *
 * Rejects values that `JSON.stringify` would silently coerce or drop (`NaN`, `Infinity`, `Date`, `Map`,
 * sparse arrays, subclasses, non-enumerable/symbol keys, or `toJSON` methods), while omitting object
 * properties whose value is `undefined`. Frozen because it is shared across sealers.
 */
export const json: Readonly<Codec> = /* @__PURE__ */ Object.freeze<Codec>({
  encode: (value) => encodeUtf8(stringifyStrict(value)),
  decode: (payload) => parseJson(() => decodeUtf8(payload)),
})

/** Parses JSON while replacing the native error message so payload contents are never leaked. */
export function parseJson(readText: () => string): unknown {
  try {
    return JSON.parse(readText())
  } catch {
    throw new SyntaxError('The payload is not JSON')
  }
}

/** Serializes a strictly JSON-compatible value to a JSON string, throwing `TypeError` otherwise. */
export function stringifyStrict(value: unknown): string {
  if (!isJsonValue(value)) throw new TypeError('The value is not JSON serializable')
  return JSON.stringify(value)
}

function isJsonValue(value: unknown, seen = new WeakSet<object>()): boolean {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true
  if (typeof value === 'number') return Number.isFinite(value)
  if (typeof value !== 'object') return false

  // Shared objects are valid; cycles pass here and are rejected by JSON.stringify.
  if (seen.has(value)) return true
  seen.add(value)

  if (typeof (value as { toJSON?: unknown }).toJSON === 'function') return false

  const proto = Object.getPrototypeOf(value)
  if (Array.isArray(value)) {
    if (proto !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) return false
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i) || !isJsonValue(value[i], seen)) return false
    }
    return true
  }

  if (proto !== Object.prototype && proto !== null) return false

  const keys = Object.keys(value)
  if (keys.length !== Reflect.ownKeys(value).length) return false
  for (const key of keys) {
    const prop = (value as Record<string, unknown>)[key]
    if (prop !== undefined && !isJsonValue(prop, seen)) return false
  }
  return true
}
