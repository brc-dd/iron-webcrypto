// Characters that `JSON.stringify` escapes: `"`, `\`, control chars U+0000–U+001F, and surrogates U+D800–U+DFFF.
// oxlint-disable-next-line no-control-regex
const NEEDS_ESCAPE = /["\\\x00-\x1f\ud800-\udfff]/

const isRawJSON = (JSON as { isRawJSON?: (value: unknown) => value is { rawJSON: string } }).isRawJSON

/** Single-pass lossless JSON serializer that reads each property at most once. */
export function stringifyLossless(value: unknown): string {
  try {
    return serializeValue(value)
  } catch {
    throw new Error('Data is not JSON serializable')
  }
}

/** Parses JSON without leaking decrypted payload fragments in the error message. */
export function parseJson(text: string): unknown {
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

  // Unlike v3, v2 accepts Array subclasses and arrays with extra properties as long as they have no `toJSON`.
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
  // Accept cross-realm `Object.prototype` while rejecting forged null-prototype classes (`class A extends null {}`).
  const ctor = Object.getOwnPropertyDescriptor(proto, 'constructor')?.value
  return typeof ctor === 'function' && ctor.prototype === proto && ctor instanceof ctor
}
