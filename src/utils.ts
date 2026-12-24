import type { Bytes } from './encoding.ts'

/** Ensures global WebCrypto primitives are available. */
export function assertWebCrypto(): void {
  if (
    typeof globalThis.crypto?.subtle?.importKey !== 'function' ||
    typeof globalThis.crypto?.getRandomValues !== 'function'
  ) {
    throw new Error('WebCrypto API is not available in this runtime')
  }
}

/** Returns `true` for non-null plain/record objects excluding arrays, typed arrays, DataViews, and ArrayBuffers. */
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
    return undefined
  }
}

/** Single-pass lossless JSON serializer that reads each property at most once. */
export function losslessJsonStringify(data: unknown): string {
  try {
    return serializeJson(data)
  } catch {
    throw new Error('Data is not JSON serializable')
  }
}

/** Parses JSON without leaking decrypted payload fragments in the error message. */
export function jsonParse(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    throw new Error('Failed parsing sealed object JSON', { cause: new SyntaxError('Payload is not valid JSON') })
  }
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
    if (proto !== Array.prototype || Reflect.ownKeys(value).length !== len + 1) {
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

  if (proto !== Object.prototype && proto !== null) {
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
