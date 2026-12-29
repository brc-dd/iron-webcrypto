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

/** Single-pass iterative lossless JSON serializer that reads each property at most once. */
export function losslessJsonStringify(data: unknown): string {
  try {
    return stringifyStrict(data)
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

function stringifyStrict(value: unknown): string {
  if (typeof value !== 'object' || value === null) return serializePrimitive(value)

  const vals: object[] = []
  const frames: (string[] | number)[] = []
  const indices: number[] = []
  const firsts: boolean[] = []
  let seen: Set<object> | undefined

  const rootFrame = validateContainer(value, vals, seen)
  if (typeof rootFrame === 'string') return rootFrame

  let curVal: object = value
  let curFrame: string[] | number = rootFrame
  let curIdx = 0
  let curFirst = true
  vals.push(value)
  let out = typeof curFrame === 'number' ? '[' : '{'

  outer: while (true) {
    if (typeof curFrame === 'number') {
      const arr = curVal as unknown[]
      const len = curFrame
      while (curIdx < len) {
        const i = curIdx++
        if (!Object.hasOwn(arr, i)) throw new TypeError()
        if (i > 0) out += ','
        const el = arr[i]
        if (typeof el === 'object' && el !== null) {
          const nextFrame = validateContainer(el, vals, seen)
          if (typeof nextFrame === 'string') {
            out += nextFrame
          } else {
            frames.push(len)
            indices.push(curIdx)
            firsts.push(false)
            if (!seen && vals.length >= 32) seen = new Set(vals)
            seen?.add(el)
            vals.push(el)
            curVal = el
            curFrame = nextFrame
            curIdx = 0
            curFirst = true
            out += typeof nextFrame === 'number' ? '[' : '{'
            continue outer
          }
        } else {
          out += serializePrimitive(el)
        }
      }
      out += ']'
    } else {
      const obj = curVal as Record<string, unknown>
      const keys = curFrame
      const len = keys.length
      let local = ''
      while (curIdx < len) {
        const key = keys[curIdx++]!
        const prop = obj[key]
        if (prop === undefined) continue
        if (curFirst) curFirst = false
        else local += ','
        local += `${quoteString(key)}:`
        if (typeof prop === 'object' && prop !== null) {
          const nextFrame = validateContainer(prop, vals, seen)
          if (typeof nextFrame === 'string') {
            local += nextFrame
          } else {
            out += local + (typeof nextFrame === 'number' ? '[' : '{')
            frames.push(keys)
            indices.push(curIdx)
            firsts.push(curFirst)
            if (!seen && vals.length >= 32) seen = new Set(vals)
            seen?.add(prop)
            vals.push(prop)
            curVal = prop
            curFrame = nextFrame
            curIdx = 0
            curFirst = true
            continue outer
          }
        } else {
          local += serializePrimitive(prop)
        }
      }
      out += `${local}}`
    }

    seen?.delete(curVal)
    vals.pop()
    if (vals.length === 0) return out
    curVal = vals[vals.length - 1]!
    curFrame = frames.pop()!
    curIdx = indices.pop()!
    curFirst = firsts.pop()!
  }
}

function serializePrimitive(value: unknown): string {
  if (value === null) return 'null'
  switch (typeof value) {
    case 'string':
      return quoteString(value)
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError()
      return String(value)
    case 'boolean':
      return value ? 'true' : 'false'
    default:
      throw new TypeError()
  }
}

/** Validates a container and returns its keys (object), snapshotted length (array), or raw JSON text (`JSON.rawJSON`). */
function validateContainer(value: object, vals: object[], seen: Set<object> | undefined): string[] | number | string {
  const proto = Object.getPrototypeOf(value) as object | null
  if (proto === null && isRawJSON?.(value)) return value.rawJSON

  if (seen ? seen.has(value) : vals.includes(value)) throw new TypeError()

  if (Array.isArray(value)) {
    if ('toJSON' in value) throw new TypeError()
    return value.length
  }

  if (proto !== null && !isPlainObjectProto(proto)) throw new TypeError()
  const keys = Object.keys(value)
  if (keys.length !== Object.getOwnPropertyNames(value).length || Object.getOwnPropertySymbols(value).length !== 0) {
    throw new TypeError()
  }
  return keys
}

function isPlainObjectProto(proto: object | null): boolean {
  if (proto === Object.prototype) return true
  if (proto === null || Object.getPrototypeOf(proto) !== null) return false
  const ctor = Object.getOwnPropertyDescriptor(proto, 'constructor')?.value
  return typeof ctor === 'function' && ctor.prototype === proto && ctor instanceof ctor
}
