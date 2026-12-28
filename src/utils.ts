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

const typedArrayTagDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(
  /* @__PURE__ */ Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)
const arrayBufferByteLengthDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength')

function isArrayBuffer(value: unknown): boolean {
  if (value instanceof ArrayBuffer) return true
  if (Object.prototype.toString.call(value) !== '[object ArrayBuffer]') return false
  try {
    arrayBufferByteLengthDesc?.get?.call(value)
    return true
  } catch {
    return false
  }
}

/** Realm-independent `Uint8Array` check. */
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
      if (!Number.isFinite(value)) throw new TypeError()
      return String(value)
    case 'string':
      return JSON.stringify(value)
    case 'object':
      break
    default:
      throw new TypeError()
  }

  const seen = ancestors ?? new Set<object>()
  if (seen.has(value)) throw new TypeError()

  if (Array.isArray(value)) {
    if ('toJSON' in value) throw new TypeError()
    const len = value.length
    seen.add(value)
    try {
      let out = '['
      for (let i = 0; i < len; i++) {
        if (!Object.hasOwn(value, i)) throw new TypeError()
        if (i > 0) out += ','
        out += serializeJson(value[i], seen)
      }
      return `${out}]`
    } finally {
      seen.delete(value)
    }
  }

  const proto = Object.getPrototypeOf(value)
  if (proto !== null && !isPlainObjectProto(proto)) throw new TypeError()

  const keys = Object.keys(value)
  if (keys.length !== Reflect.ownKeys(value).length) throw new TypeError()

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
