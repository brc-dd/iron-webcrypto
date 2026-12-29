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
  const proto = Object.getPrototypeOf(value) as object | null
  if (proto === Object.prototype || proto === null) return false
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

// Characters that `JSON.stringify` escapes: `"`, `\`, control chars U+0000–U+001F, and surrogates U+D800–U+DFFF.
// oxlint-disable-next-line no-control-regex
const NEEDS_ESCAPE = /["\\\x00-\x1f\ud800-\udfff]/

const isRawJSON = (JSON as { isRawJSON?: (value: unknown) => value is { rawJSON: string } }).isRawJSON

/** Single-pass lossless JSON serializer that reads each property at most once. */
export function losslessJsonStringify(data: unknown): string {
  try {
    return serializeValue(data)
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

function quoteString(text: string): string {
  return NEEDS_ESCAPE.test(text) ? JSON.stringify(text) : `"${text}"`
}

function serializeValue(value: unknown, ancestors?: object[]): string {
  if (value === null) return 'null'
  switch (typeof value) {
    case 'string':
      return quoteString(value)
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError()
      return String(value)
    case 'boolean':
      return value ? 'true' : 'false'
    case 'object':
      return serializeObject(value, ancestors)
    default:
      throw new TypeError()
  }
}

function serializeObject(value: object, ancestors?: object[]): string {
  const proto = Object.getPrototypeOf(value) as object | null
  if (proto === null && isRawJSON?.(value)) {
    if (!value.rawJSON.isWellFormed()) throw new TypeError()
    return value.rawJSON
  }
  if (ancestors?.includes(value)) throw new TypeError()

  if (Array.isArray(value)) {
    if ('toJSON' in value) throw new TypeError()
    return serializeArray(value, ancestors)
  }

  if (proto !== null && !isPlainObjectProto(proto)) throw new TypeError()
  return serializePlainObject(value as Record<string, unknown>, ancestors)
}

function serializeArray(value: unknown[], ancestors?: object[]): string {
  const len = value.length
  let stack = ancestors
  let pushed = false
  try {
    let out = '['
    for (let i = 0; i < len; i++) {
      if (!Object.hasOwn(value, i)) throw new TypeError()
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
    throw new TypeError()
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

function isPlainObjectProto(proto: object | null): boolean {
  if (proto === Object.prototype) return true
  if (proto === null || Object.getPrototypeOf(proto) !== null) return false
  const ctor = Object.getOwnPropertyDescriptor(proto, 'constructor')?.value
  return typeof ctor === 'function' && ctor.prototype === proto && ctor instanceof ctor
}
