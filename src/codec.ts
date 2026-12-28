import { decodeUtf8, encodeUtf8 } from './encoding.ts'

/**
 * Serializes values into payload bytes for sealing and deserializes them back on unsealing.
 *
 * Both methods are invoked with the codec object as `this`, so class instances work naturally.
 *
 * @example Custom permissive JSON codec
 * ```ts
 * const encoder = new TextEncoder()
 * const decoder = new TextDecoder('utf-8', { fatal: true }) // strips a leading BOM
 *
 * const permissiveJson: Codec = {
 *   encode: (value) => {
 *     const text = JSON.stringify(value)
 *     if (text === undefined) throw new TypeError('Value is not JSON-serializable')
 *     return encoder.encode(text)
 *   },
 *   decode: (payload) => JSON.parse(decoder.decode(payload)),
 * }
 * ```
 */
export interface Codec {
  /**
   * Synchronously encodes a value into payload bytes. The sealer copies the returned bytes.
   * Throwing (or returning a non-`Uint8Array`) causes `seal` to reject with `IronError('ENCODE')`.
   */
  encode(value: unknown): Uint8Array
  /**
   * Decodes payload bytes from an authentic, unexpired ticket. May return a `Promise`.
   * Throwing or rejecting causes `unseal` to reject with `IronError('DECODE')`.
   */
  decode(payload: Uint8Array<ArrayBuffer>): unknown
}

/**
 * Default strict JSON UTF-8 codec.
 *
 * Accepts only values that round-trip cleanly through JSON: `null`, booleans, finite numbers, strings, dense plain
 * arrays, and plain objects (`Object.create(null)` is accepted but decodes as an ordinary object). Undefined own
 * object properties are omitted, and `-0` serializes as `0`. Values that `JSON.stringify` would silently coerce or
 * drop (`NaN`, `Infinity`, `Date`, `Map`, class instances, sparse arrays, symbol keys, non-enumerable object
 * properties, or objects with a `toJSON` method) are rejected with a `TypeError`.
 *
 * `decode` requires valid UTF-8 without a leading BOM and valid JSON. Any failure throws a generic `SyntaxError`
 * without quoting payload bytes. Properties named `__proto__` are preserved as ordinary own properties.
 */
export const json: Readonly<{
  encode(value: unknown): Uint8Array<ArrayBuffer>
  decode(payload: Uint8Array<ArrayBuffer>): unknown
}> = /* @__PURE__ */ Object.freeze({
  encode: (value: unknown) => encodeUtf8(stringifyStrict(value)),
  decode: (payload: Uint8Array<ArrayBuffer>) => {
    try {
      return JSON.parse(decodeUtf8(payload))
    } catch {
      throw new SyntaxError('Payload is not valid JSON')
    }
  },
})

/** Parses JSON without leaking payload content in the thrown `SyntaxError`. */
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    throw new SyntaxError('Payload is not valid JSON')
  }
}

/** Single-pass strict JSON serializer that reads each property at most once. */
export function stringifyStrict(value: unknown): string {
  return serializeJson(value)
}

function serializeJson(value: unknown, ancestors?: Set<object>): string {
  if (value === null) return 'null'
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false'
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError('Value is not JSON-serializable')
      return String(value)
    case 'string':
      return JSON.stringify(value)
    case 'object':
      break
    default:
      throw new TypeError('Value is not JSON-serializable')
  }

  const seen = ancestors ?? new Set<object>()
  if (seen.has(value)) throw new TypeError('Value contains a circular reference')

  const proto = Object.getPrototypeOf(value)
  if (Array.isArray(value)) {
    const len = value.length
    if (!isPlainArrayProto(proto) || Reflect.ownKeys(value).length !== len + 1) {
      throw new TypeError('Value is not JSON-serializable')
    }
    seen.add(value)
    try {
      let out = '['
      for (let i = 0; i < len; i++) {
        if (!Object.hasOwn(value, i)) throw new TypeError('Value is not JSON-serializable')
        if (i > 0) out += ','
        out += serializeJson(value[i], seen)
      }
      return `${out}]`
    } finally {
      seen.delete(value)
    }
  }

  if (proto !== null && !isPlainObjectProto(proto)) {
    throw new TypeError('Value is not JSON-serializable')
  }

  const keys = Object.keys(value)
  if (keys.length !== Reflect.ownKeys(value).length) {
    throw new TypeError('Value is not JSON-serializable')
  }

  seen.add(value)
  try {
    let out = '{'
    let first = true
    for (const key of keys) {
      const prop = (value as Record<string, unknown>)[key]
      if (prop === undefined) continue
      if (!first) out += ','
      first = false
      out += `${JSON.stringify(key)}:${serializeJson(prop, seen)}`
    }
    return `${out}}`
  } finally {
    seen.delete(value)
  }
}

function isPlainObjectProto(proto: unknown): boolean {
  if (proto === Object.prototype) return true
  if (proto === null || typeof proto !== 'object' || Object.getPrototypeOf(proto) !== null) return false
  const desc = Object.getOwnPropertyDescriptor(proto, 'constructor')
  if (!desc || !('value' in desc) || typeof desc.value !== 'function') return false
  return desc.value.prototype === proto && desc.value instanceof desc.value
}

function isPlainArrayProto(proto: unknown): boolean {
  if (proto === Array.prototype) return true
  return proto !== null && Array.isArray(proto) && isPlainObjectProto(Object.getPrototypeOf(proto))
}
