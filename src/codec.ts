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
 * arrays, plain objects (`Object.create(null)` is accepted but decodes as an ordinary object), and `JSON.rawJSON()`
 * values (emitted verbatim). Undefined own object properties are omitted, and `-0` serializes as `0`. Values that
 * `JSON.stringify` would silently coerce or drop (`NaN`, `Infinity`, `Date`, `Map`, class instances, sparse arrays,
 * symbol keys, non-enumerable object properties, or objects with a `toJSON` method) are rejected with a `TypeError`.
 *
 * `decode` requires valid UTF-8 without a leading BOM and valid JSON. Any failure throws a generic `SyntaxError`
 * without quoting payload bytes. Properties named `__proto__` are preserved as ordinary own properties.
 *
 * Serialization is recursive, so payloads nested thousands of levels deep can hit the runtime call-stack limit.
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

// Characters that `JSON.stringify` escapes: `"`, `\`, control chars U+0000–U+001F, and surrogates U+D800–U+DFFF.
// oxlint-disable-next-line no-control-regex
const NEEDS_ESCAPE = /["\\\x00-\x1f\ud800-\udfff]/

const isRawJSON = (JSON as { isRawJSON?: (value: unknown) => value is { rawJSON: string } }).isRawJSON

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
  return serializeValue(value)
}

function quoteString(text: string): string {
  return NEEDS_ESCAPE.test(text) ? JSON.stringify(text) : `"${text}"`
}

function serializeValue(value: unknown, ancestors?: object[]): string {
  if (value === null) return 'null'
  switch (typeof value) {
    case 'string':
      return quoteString(value)
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError('Value is not JSON-serializable')
      return String(value)
    case 'boolean':
      return value ? 'true' : 'false'
    case 'object':
      return serializeObject(value, ancestors)
    default:
      throw new TypeError('Value is not JSON-serializable')
  }
}

function serializeObject(value: object, ancestors?: object[]): string {
  const proto = Object.getPrototypeOf(value) as object | null
  if (proto === null && isRawJSON?.(value)) {
    if (!value.rawJSON.isWellFormed()) throw new TypeError('Value is not JSON-serializable')
    return value.rawJSON
  }
  if (ancestors?.includes(value)) throw new TypeError('Value contains a circular reference')

  if (Array.isArray(value)) {
    if (!isPlainArrayProto(proto)) throw new TypeError('Value is not JSON-serializable')
    return serializeArray(value, ancestors)
  }

  if (proto !== null && !isPlainObjectProto(proto)) throw new TypeError('Value is not JSON-serializable')
  return serializePlainObject(value as Record<string, unknown>, ancestors)
}

function serializeArray(value: unknown[], ancestors?: object[]): string {
  const len = value.length
  if (!hasDenseOwnArrayKeys(value, len)) throw new TypeError('Value is not JSON-serializable')

  let stack = ancestors
  let pushed = false
  try {
    let out = '['
    for (let i = 0; i < len; i++) {
      if (!Object.hasOwn(value, i)) throw new TypeError('Value is not JSON-serializable')
      if (i > 0) out += ','
      const el = value[i]
      if (typeof el === 'object' && el !== null) {
        if (!pushed) {
          stack ??= []
          stack.push(value)
          pushed = true
        }
        out += serializeObject(el, stack)
      } else {
        out += serializeValue(el)
      }
    }
    return `${out}]`
  } finally {
    if (pushed) stack?.pop()
  }
}

function serializePlainObject(value: Record<string, unknown>, ancestors?: object[]): string {
  const keys = Object.keys(value)
  if (keys.length !== Object.getOwnPropertyNames(value).length || Object.getOwnPropertySymbols(value).length !== 0) {
    throw new TypeError('Value is not JSON-serializable')
  }

  let stack = ancestors
  let pushed = false
  try {
    let out = '{'
    let first = true
    for (const key of keys) {
      const prop = value[key]
      if (prop === undefined) continue
      if (first) first = false
      else out += ','
      out += `${quoteString(key)}:`
      if (typeof prop === 'object' && prop !== null) {
        if (!pushed) {
          stack ??= []
          stack.push(value)
          pushed = true
        }
        out += serializeObject(prop, stack)
      } else {
        out += serializeValue(prop)
      }
    }
    return `${out}}`
  } finally {
    if (pushed) stack?.pop()
  }
}

function hasDenseOwnArrayKeys(value: unknown[], len: number): boolean {
  const ownKeys = Reflect.ownKeys(value)
  if (ownKeys.length !== len + 1) return false
  // Per ECMA-262 §10.1.11.1, a dense ordinary array has own keys `['0', ..., len - 1, 'length']`.
  if (ownKeys[len] === 'length') return true
  // Fallback for Proxy traps returning `'length'` in a non-trailing position.
  let sawLength = false
  for (let i = 0; i <= len; i++) {
    const key = ownKeys[i]
    if (key === 'length') {
      if (sawLength) return false
      sawLength = true
    } else if (typeof key !== 'string') {
      return false
    } else {
      const idx = Number(key)
      if (!Number.isInteger(idx) || idx < 0 || idx >= len || String(idx) !== key) return false
    }
  }
  return sawLength
}

function isPlainObjectProto(proto: object | null): boolean {
  if (proto === Object.prototype) return true
  if (proto === null || Object.getPrototypeOf(proto) !== null) return false
  // Accept cross-realm `Object.prototype` while rejecting forged null-prototype classes (`class A extends null {}`).
  const ctor = Object.getOwnPropertyDescriptor(proto, 'constructor')?.value
  return typeof ctor === 'function' && ctor.prototype === proto && ctor instanceof ctor
}

function isPlainArrayProto(proto: object | null): boolean {
  return proto === Array.prototype || (Array.isArray(proto) && isPlainObjectProto(Object.getPrototypeOf(proto)))
}
