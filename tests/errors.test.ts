import { assert, assertEquals, assertInstanceOf, assertMatch, assertRejects } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { createSealer, IronError, type Key, type SealerOptions } from 'iron-webcrypto'
import { defaults, seal, type SealOptions, unseal } from 'iron-webcrypto/legacy'
import {
  ARGON2,
  assertIronError,
  bytesCodec,
  KEY,
  nonCanonicalBase64url,
  NOW,
  OPTIONS,
  PASSWORD,
  PBKDF2,
  replaceField,
  runtimeSupports,
  SAMPLE_VALUE,
  utf8,
} from './helpers.ts'

const sealer = await createSealer({ ...KEY, id: 'k1' }, { ...OPTIONS, ttl: 1000, now: () => NOW })
const ticket = await sealer.seal(SAMPLE_VALUE)
const legacyTicket = await seal(SAMPLE_VALUE, { id: 'k1', secret: PASSWORD }, defaults)

function mustNotRun(): never {
  throw new Error('Unexpected invocation')
}

function detachedBytes(): Uint8Array {
  const view = new Uint8Array(32).fill(7)
  structuredClone(view.buffer, { transfer: [view.buffer] })
  return view
}

function outOfBoundsResizableBytes(): Uint8Array {
  const buffer = new ArrayBuffer(48, { maxByteLength: 64 })
  const view = new Uint8Array(buffer, 16, 32).fill(7)
  buffer.resize(8)
  return view
}

const SAMPLE_TYPES: Record<string, () => unknown> = {
  'undefined': () => undefined,
  'null': () => null,
  'boolean': () => true,
  'number': () => 5,
  'bigint': () => 5n,
  'string': () => 'text',
  'symbol': () => Symbol('s'),
  'function': () => () => 1,
  'object with throwing coercions': () => ({ toString: mustNotRun, valueOf: mustNotRun }),
  'array': () => [1],
  'Date': () => new Date(0),
  'boxed String': () => new String('text'),
  'boxed Number': () => new Number(5),
  'Uint8Array': () => new Uint8Array(32).fill(7),
  'ArrayBuffer': () => new ArrayBuffer(32),
  'Proxy of Uint8Array': () => new Proxy(new Uint8Array(32).fill(7), {}),
  'Object.create(Uint8Array.prototype)': () => Object.create(Uint8Array.prototype),
  'iterable Object.create(Uint8Array.prototype)': () =>
    Object.assign(Object.create(Uint8Array.prototype), {
      *[Symbol.iterator]() {
        yield* new Uint8Array(32).fill(7)
      },
    }),
  'detached Uint8Array': detachedBytes,
  'out-of-bounds resizable Uint8Array': outOfBoundsResizableBytes,
  'Float64Array with the Uint8Array prototype': () =>
    Object.setPrototypeOf(new Float64Array(32).fill(0.5), Uint8Array.prototype),
  'object with the CryptoKey prototype': () =>
    Object.create(CryptoKey.prototype, { algorithm: { value: { name: 'HKDF' } }, usages: { value: ['deriveBits'] } }),
}

type TypePredicate = (value: unknown) => boolean
const isUndefined: TypePredicate = (v) => v === undefined
const isString: TypePredicate = (v) => typeof v === 'string'
const isNumber: TypePredicate = (v) => typeof v === 'number'
const isFunction: TypePredicate = (v) => typeof v === 'function'
const isArray: TypePredicate = (v) => Array.isArray(v)
const isObject: TypePredicate = (v) =>
  typeof v === 'object' &&
  v !== null &&
  !Array.isArray(v) &&
  !ArrayBuffer.isView(v) &&
  !(v instanceof Uint8Array) &&
  !(v instanceof ArrayBuffer)
const isBytes: TypePredicate = (v) => {
  try {
    return Object.prototype.toString.call(v) === '[object Uint8Array]' && (v as Uint8Array).length > 0
  } catch {
    return false
  }
}
const anyOf = (...checks: TypePredicate[]): TypePredicate => (v) => checks.some((check) => check(v))

type Slot = [accepts: TypePredicate, message: RegExp, invoke: (value: unknown) => Promise<unknown>]

const create = (key: object, options: object = {}) =>
  createSealer({ ...KEY, ...key } as Key, { ...OPTIONS, ...options })
const withPbkdf2 = (kdf: object) => create({ kdf: { ...PBKDF2, ...kdf } })
const withArgon2 = (kdf: object) => create({ kdf: { ...ARGON2, ...kdf } })
const withClock = (now: unknown) => create({ id: 'k1' }, { ttl: 1000, now: () => now })
const rawSealer = await create({}, { codec: bytesCodec })

const AAD_RE = /^aad must be a string, Uint8Array, or array of them$/
const OPTIONS_RE = /^options must be an object$/
const CLOCK_RE = /^now must return a non-negative safe integer, got /

const MAIN_SLOTS: Record<string, Slot> = {
  'keys': [isObject, /^key must be an object$/, (k) => createSealer(k as Key, OPTIONS)],
  'key list item': [isObject, /^key must be an object$/, (k) => createSealer([KEY, k as Key], OPTIONS)],
  'key.id': [anyOf(isUndefined, isString), /^key\.id must be 0 to 32 characters .*, got /, (id) => create({ id })],
  'key.secret': [
    anyOf(isString, isBytes),
    /^key\.secret must be a string, Uint8Array, or CryptoKey$/,
    (secret) => create({ secret }),
  ],
  'key.kdf': [
    anyOf(isString, isObject),
    /^key\.kdf must be an HKDF name or PBKDF2\/Argon2 options, got /,
    (kdf) => create({ kdf }),
  ],
  'kdf.name': [isString, /^kdf\.name must be a PBKDF2 or Argon2 algorithm name, got /, (name) => withPbkdf2({ name })],
  'kdf.salt (PBKDF2)': [
    anyOf(isString, isBytes),
    /^kdf\.salt must be a string or Uint8Array$/,
    (salt) => withPbkdf2({ salt }),
  ],
  'kdf.salt (Argon2)': [
    anyOf(isString, isBytes),
    /^kdf\.salt must be a string or Uint8Array$/,
    (salt) => withArgon2({ salt }),
  ],
  'kdf.iterations': [
    isNumber,
    /^kdf\.iterations must be an integer between 1 and 4294967295, got /,
    (iterations) => withPbkdf2({ iterations }),
  ],
  'kdf.ticketKdf': [isString, /^kdf\.ticketKdf must be an HKDF name, got /, (ticketKdf) => withPbkdf2({ ticketKdf })],
  'kdf.memory': [
    isNumber,
    /^kdf\.memory must be an integer between 8 and 4294967295, got /,
    (memory) => withArgon2({ memory }),
  ],
  'kdf.passes': [
    isNumber,
    /^kdf\.passes must be an integer between 1 and 4294967295, got /,
    (passes) => withArgon2({ passes }),
  ],
  'kdf.parallelism': [
    isNumber,
    /^kdf\.parallelism must be an integer between 1 and 16777215, got /,
    (parallelism) => withArgon2({ parallelism }),
  ],
  'options': [isObject, OPTIONS_RE, (options) => createSealer(KEY, options as SealerOptions)],
  'options.algorithm': [
    anyOf(isString, isArray),
    /^algorithm must be a supported algorithm name, got /,
    (algorithm) => create({}, { algorithm }),
  ],
  'options.algorithm[1]': [
    isString,
    /^algorithm must be a supported algorithm name, got /,
    (algorithm) => create({}, { algorithm: ['aes-256-gcm', algorithm] }),
  ],
  'options.ttl': [
    anyOf(isUndefined, isNumber),
    /^ttl must be a non-negative integer, got /,
    (ttl) => create({}, { ttl }),
  ],
  'options.clockTolerance': [
    anyOf(isUndefined, isNumber),
    /^clockTolerance must be a non-negative integer, got /,
    (clockTolerance) => create({}, { clockTolerance }),
  ],
  'options.maxLength': [
    anyOf(isUndefined, isNumber),
    /^maxLength must be a non-negative integer, got /,
    (maxLength) => create({}, { maxLength }),
  ],
  'options.aad': [anyOf(isUndefined, isString, isBytes, isArray), AAD_RE, (aad) => create({}, { aad })],
  'options.aad[1]': [anyOf(isString, isBytes), AAD_RE, (part) => create({}, { aad: ['tenant', part] })],
  'options.codec': [
    isUndefined,
    /^codec must provide encode and decode functions$/,
    (codec) => create({}, { codec }),
  ],
  'codec.encode': [
    isFunction,
    /^codec must provide encode and decode functions$/,
    (encode) => create({}, { codec: { encode, decode: () => 1 } }),
  ],
  'codec.decode': [
    isFunction,
    /^codec must provide encode and decode functions$/,
    (decode) => create({}, { codec: { encode: () => new Uint8Array(1), decode } }),
  ],
  'options.now': [anyOf(isUndefined, isFunction), /^now must be a function$/, (now) => create({}, { now })],
  'now() in seal': [isNumber, CLOCK_RE, async (time) => (await withClock(time)).seal(SAMPLE_VALUE)],
  'now() in unseal': [isNumber, CLOCK_RE, async (time) => (await withClock(time)).unseal(ticket)],
  'seal options': [anyOf(isUndefined, isObject), OPTIONS_RE, (o) => sealer.seal(SAMPLE_VALUE, o as object)],
  'seal options.ttl': [
    anyOf(isUndefined, isNumber),
    /^ttl must be a non-negative integer, got /,
    (ttl) => sealer.seal(SAMPLE_VALUE, { ttl } as object),
  ],
  'seal options.aad': [
    anyOf(isUndefined, isString, isBytes, isArray),
    AAD_RE,
    (aad) => sealer.seal(SAMPLE_VALUE, { aad } as object),
  ],
  'seal options.aad[1]': [
    anyOf(isString, isBytes),
    AAD_RE,
    (part) => sealer.seal(SAMPLE_VALUE, { aad: ['tenant', part] } as object),
  ],
  'unseal options': [anyOf(isUndefined, isObject), OPTIONS_RE, (o) => sealer.unseal(ticket, o as object)],
  'unseal options.aad': [
    anyOf(isUndefined, isString, isBytes, isArray),
    AAD_RE,
    (aad) => sealer.unseal(ticket, { aad } as object),
  ],
  'unseal options.aad[1]': [
    anyOf(isString, isBytes),
    AAD_RE,
    (part) => sealer.unseal(ticket, { aad: ['tenant', part] } as object),
  ],
}

const legacyOptions = (changes: object, step: object = {}): SealOptions => ({
  ...defaults,
  encryption: { ...defaults.encryption, ...step },
  integrity: { ...defaults.integrity, ...step },
  ...changes,
})
const legacySeal = (changes: object, step: object = {}) => seal(SAMPLE_VALUE, PASSWORD, legacyOptions(changes, step))
const legacyUnseal = (changes: object, step: object = {}) =>
  unseal(legacyTicket, PASSWORD, legacyOptions(changes, step))

const LEGACY_SLOTS: Record<string, Slot> = {
  'seal options': [isObject, /^Bad options$/, (o) => seal(SAMPLE_VALUE, PASSWORD, o as SealOptions)],
  'unseal options': [isObject, /^Bad options$/, (o) => unseal(legacyTicket, PASSWORD, o as SealOptions)],
  'options.encryption': [isObject, /^Bad options$/, (encryption) => legacySeal({ encryption })],
  'options.integrity': [isObject, /^Bad options$/, (integrity) => legacyUnseal({ integrity })],
  'step.algorithm': [isString, /^Unknown algorithm: /, (algorithm) => legacySeal({}, { algorithm })],
  'step.minPasswordlength': [
    isNumber,
    /^Bad options: minPasswordlength$/,
    (minPasswordlength) => legacyUnseal({}, { minPasswordlength }),
  ],
  'step.iterations': [isNumber, /^Bad options: iterations$/, (iterations) => legacyUnseal({}, { iterations })],
  'step.saltBits': [
    isNumber,
    /^Bad options: saltBits$|^Missing salt and saltBits options$/,
    (saltBits) => legacySeal({}, { saltBits }),
  ],
  'options.ttl': [anyOf(isUndefined, isNumber), /^Bad options: ttl$/, (ttl) => legacySeal({ ttl })],
  'seal localtimeOffsetMsec': [
    anyOf(isUndefined, isNumber),
    /^Bad options: localtimeOffsetMsec$/,
    (localtimeOffsetMsec) => legacySeal({ localtimeOffsetMsec }),
  ],
  'unseal localtimeOffsetMsec': [
    anyOf(isUndefined, isNumber),
    /^Bad options: localtimeOffsetMsec$/,
    (localtimeOffsetMsec) => legacyUnseal({ localtimeOffsetMsec }),
  ],
  'options.timestampSkewSec': [
    isNumber,
    /^Bad options: timestampSkewSec$/,
    (timestampSkewSec) => legacyUnseal({ timestampSkewSec }),
  ],
  'options.encode': [anyOf(isUndefined, isFunction), /^Bad options: encode$/, (encode) => legacySeal({ encode })],
  'options.decode': [anyOf(isUndefined, isFunction), /^Bad options: decode$/, (decode) => legacyUnseal({ decode })],
  'seal password': [
    anyOf(isString, isBytes, isObject),
    /^Empty password$/,
    (pw) => seal(SAMPLE_VALUE, pw as string, defaults),
  ],
  'unseal password': [
    anyOf(isString, isBytes, isObject),
    /^Empty password$/,
    (pw) => unseal(legacyTicket, pw as string, defaults),
  ],
  'password.secret': [
    anyOf(isString, isBytes),
    /^Empty password$/,
    (secret) => seal(SAMPLE_VALUE, { secret } as { secret: string }, defaults),
  ],
  'password.encryption': [
    anyOf(isString, isBytes),
    /^Empty password$/,
    (encryption) =>
      seal(SAMPLE_VALUE, { encryption, integrity: PASSWORD } as { encryption: string; integrity: string }, defaults),
  ],
  'password.integrity': [
    anyOf(isString, isBytes),
    /^Empty password$/,
    (integrity) =>
      seal(
        SAMPLE_VALUE,
        { encryption: new Uint8Array(32).fill(7), integrity } as { encryption: Uint8Array; integrity: string },
        defaults,
      ),
  ],
  'password.id': [
    anyOf(isUndefined, isString),
    /^Invalid password id$/,
    (id) => seal(SAMPLE_VALUE, { id, secret: PASSWORD } as { id: string; secret: string }, defaults),
  ],
}

describe('type validation across all argument slots', () => {
  for (const [entry, slots] of [['main', MAIN_SLOTS], ['legacy', LEGACY_SLOTS]] as const) {
    for (const [slot, [accepts, message, invoke]] of Object.entries(slots)) {
      it(`throws TypeError for invalid ${entry} ${slot}`, async () => {
        let rejected = 0
        for (const [label, make] of Object.entries(SAMPLE_TYPES)) {
          if (accepts(make())) continue
          const error = await assertRejects(() => invoke(make()), Error, undefined, label)
          assertEquals(error.constructor, TypeError, `${label}: ${error.constructor.name}: ${error.message}`)
          assertMatch(error.message, message, label)
          rejected++
        }
        assert(rejected >= 7)
      })
    }
  }

  it('rejects non-string tickets with MALFORMED and returns true from needsReseal', async () => {
    for (const make of Object.values(SAMPLE_TYPES)) {
      if (isString(make())) continue
      await assertIronError(sealer.unseal(make() as string), 'MALFORMED')
      await assertIronError(unseal(make() as string, PASSWORD, defaults), 'MALFORMED')
      assertEquals(sealer.needsReseal(make() as string), true)
    }
  })
})

describe('error messages and secret redaction', () => {
  const formatted: [label: string, value: unknown, shown: string][] = [
    ['string', '3600', '"3600"'],
    ['empty string', '', '""'],
    ['string with newline', 'a\nb', '"a\\nb"'],
    ['40-char string', 'x'.repeat(40), `"${'x'.repeat(40)}"`],
    ['41-char string (truncated)', 'x'.repeat(41), `"${'x'.repeat(40)}..."`],
    ['number', -1, '-1'],
    ['NaN', NaN, 'NaN'],
    ['null', null, 'null'],
    ['boolean', true, 'true'],
    ['bigint', 5n, 'a bigint'],
    ['symbol', Symbol('s'), 'a symbol'],
    ['function', () => 1, 'a function'],
    ['array', [1], 'an array'],
    ['object', { toString: mustNotRun, valueOf: mustNotRun }, 'an object'],
  ]
  for (const [label, value, shown] of formatted) {
    it(`formats ${label} safely as ${shown}`, async () => {
      const error = await assertRejects(() => create({}, { ttl: value }), Error)
      assertEquals(error.message, `ttl must be a non-negative integer, got ${shown}`)
    })
  }

  const unlisted: [label: string, input: string, message: string][] = [
    ['key id', ticket.replace('*k1*', '*k9*'), 'Unrecognized key id "k9"'],
    ['missing key id', ticket.replace('*k1*', '**'), 'Unrecognized ticket without key id'],
    ['algorithm code', ticket.replace('A256GCM', 'X256.TEST'), 'Unrecognized algorithm code "X256.TEST"'],
  ]
  for (const [label, input, message] of unlisted) {
    it(`reports unlisted ${label}`, async () => {
      await assertIronError(sealer.unseal(input), 'UNRECOGNIZED', message)
    })
  }

  it('reports actual and max length when seal exceeds maxLength', async () => {
    const tight = await create({ id: 'k1' }, { ttl: 1000, now: () => NOW, maxLength: ticket.length - 1 })
    await assertIronError(
      tight.seal(SAMPLE_VALUE),
      'ENCODE',
      `Ticket length ${ticket.length} exceeds maxLength ${ticket.length - 1}`,
    )
  })

  it('reports unseal of a ticket longer than maxLength', async () => {
    const tight = await create({ id: 'k1' }, { ttl: 1000, now: () => NOW, maxLength: ticket.length - 1 })
    await assertIronError(tight.unseal(ticket), 'MALFORMED', 'Ticket length exceeds maxLength')
  })

  it('checks maxLength before the ticket grammar', async () => {
    const tight = await create({ id: 'k1' }, { ttl: 1000, now: () => NOW, maxLength: ticket.length - 1 })
    await assertIronError(tight.unseal(`${ticket}*`), 'MALFORMED', 'Ticket length exceeds maxLength')
  })

  it('checks the body encoding before the algorithm code', async () => {
    const input = replaceField(ticket.replace('A256GCM', 'X256.TEST'), 5, nonCanonicalBase64url)
    await assertIronError(sealer.unseal(input), 'MALFORMED', 'Malformed Fe26.3 ticket')
  })

  const optionalPrimitives: [label: string, name: string, key: Key, options?: SealerOptions][] = [
    ['HKDF', 'hkdf-sha3-256', { ...KEY, kdf: 'hkdf-sha3-256' }],
    ['ticketKdf', 'hkdf-sha3-256', { ...KEY, kdf: { ...PBKDF2, ticketKdf: 'hkdf-sha3-256' } }],
    ['PBKDF2', 'pbkdf2-sha3-256 with the given parameters', { ...KEY, kdf: { ...PBKDF2, name: 'pbkdf2-sha3-256' } }],
    ['algorithm', 'aes-256-ocb', KEY, { algorithm: 'aes-256-ocb' }],
    ['secondary algorithm', 'aes-256-cbc+kmac256', KEY, { algorithm: ['aes-256-gcm', 'aes-256-cbc+kmac256'] }],
  ]
  for (const [label, name, key, options = OPTIONS] of optionalPrimitives) {
    it(`names unsupported ${label} when runtime lacks it`, async () => {
      const supported = await runtimeSupports(key, options.algorithm)
      const creating = createSealer(key, options)
      if (supported) await creating
      else {
        const error = await assertIronError(creating, 'UNSUPPORTED', `Runtime does not support ${name}`)
        assertInstanceOf(error.cause, Error)
      }
    })
  }

  const MARKER = 'SECRET-MARKER-VALUE'
  const leakChecks: [label: string, run: () => Promise<unknown>][] = [
    ['short secret', () => create({ secret: MARKER })],
    ['ill-formed secret', () => create({ secret: `${MARKER}\ud83d` })],
    ['ill-formed salt', () => withPbkdf2({ salt: `${MARKER}\ud83d` })],
    ['ill-formed aad', () => create({}, { aad: `${MARKER}\ud83d` })],
    ['unserializable value', () => sealer.seal({ a: MARKER, b: new Date(0) })],
    ['oversized ticket', async () => (await create({}, { maxLength: 100 })).seal(MARKER.repeat(9))],
    ['non-JSON payload', async () => sealer.unseal(await rawSealer.seal(utf8(MARKER)))],
    ['malformed ticket', () => sealer.unseal(MARKER)],
    [
      'wrong-key ticket',
      async () => sealer.unseal(await (await create({ id: 'k1', secret: MARKER.repeat(2) })).seal(SAMPLE_VALUE)),
    ],
    ['short legacy password', () => seal(SAMPLE_VALUE, MARKER, defaults)],
    ['unserializable legacy value', () => seal({ a: MARKER, b: new Date(0) }, PASSWORD, defaults)],
    [
      'non-JSON legacy payload',
      async () => unseal(await seal(SAMPLE_VALUE, PASSWORD, { ...defaults, encode: () => MARKER }), PASSWORD, defaults),
    ],
    ['malformed legacy ticket', () => unseal(MARKER, PASSWORD, defaults)],
  ]
  for (const [label, run] of leakChecks) {
    it(`never leaks sensitive data for ${label}`, async () => {
      let current: unknown = await assertRejects(run, Error)
      while (current instanceof Error) {
        assert(!current.message.includes('SECRET-MARKER'), current.message)
        current = current.cause
      }
    })
  }
})

describe('IronError shape', () => {
  it('exposes name and code as its only enumerable own properties', async () => {
    const error = await assertIronError(sealer.unseal('not-a-ticket'), 'MALFORMED')
    assert(error instanceof IronError && !(error instanceof TypeError) && !(error instanceof RangeError))
    assertEquals(Object.keys(error), ['name', 'code'])
  })
})

function wrapInProxies<T>(value: T, reads = new Map<string, number>(), path = ''): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value
  return new Proxy(value, {
    get(target, prop, receiver) {
      const fullPath = `${path}.${String(prop)}`
      reads.set(fullPath, (reads.get(fullPath) ?? 0) + 1)
      return wrapInProxies(Reflect.get(target, prop, receiver), reads, fullPath)
    },
  })
}

function wrapInGetters<T>(value: T): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value
  if (Array.isArray(value)) return value.map(wrapInGetters) as T
  const copy = {}
  for (const [name, prop] of Object.entries(value)) {
    Object.defineProperty(copy, name, { get: () => wrapInGetters(prop), enumerable: true })
  }
  return copy as T
}

function deepFreeze<T>(value: T): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value
  Object.values(value).forEach(deepFreeze)
  return Object.freeze(value)
}

describe('argument reading and snapshotting', () => {
  const makeKeys = (): [Key, Key] => [
    { id: 'k2', secret: new Uint8Array(32).fill(2), kdf: { ...PBKDF2 } },
    { id: 'k1', ...KEY },
  ]
  const makeOptions = (): SealerOptions => ({
    algorithm: ['aes-256-cbc+hmac-sha256', 'aes-256-gcm'],
    ttl: 1000,
    aad: ['tenant', new Uint8Array([1, 2])],
    now: () => NOW,
  })
  const makeCallOptions = () => ({ aad: ['request', 'user-42'] })
  const makeValue = () => structuredClone(SAMPLE_VALUE)
  const makePasswords = () => ({ k1: { secret: PASSWORD }, k0: 'x'.repeat(32) })
  const makeLegacyOptions = () => ({ ...defaults, ttl: 1000, encryption: { ...defaults.encryption } })

  for (
    const [label, wrap] of [['proxies', wrapInProxies], ['getters', wrapInGetters], [
      'frozen objects',
      deepFreeze,
    ]] as const
  ) {
    it(`accepts ${label} across both entries`, async () => {
      const plain = await createSealer(makeKeys(), makeOptions())
      const wrapped = await createSealer(wrap(makeKeys()), wrap(makeOptions()))

      const sealed = await wrapped.seal(wrap(makeValue()), wrap(makeCallOptions()))
      assertMatch(sealed, /^Fe26\.3\*k2\*A256CBC\.HS256\*1800000001000\*/)
      assertEquals(await plain.unseal(sealed, makeCallOptions()), SAMPLE_VALUE)
      assertEquals(
        await wrapped.unseal(await plain.seal(SAMPLE_VALUE, makeCallOptions()), wrap(makeCallOptions())),
        SAMPLE_VALUE,
      )
      await assertIronError(wrapped.unseal(ticket, wrap({ aad: undefined })), 'INTEGRITY')

      const pw = { id: 'k1', secret: PASSWORD }
      const legacySealed = await seal(wrap(makeValue()), wrap(pw), wrap(makeLegacyOptions()))
      assertMatch(legacySealed, /^Fe26\.2\*k1\*/)
      for (const text of [legacySealed, legacyTicket]) {
        assertEquals(await unseal(text, wrap(makePasswords()), wrap(makeLegacyOptions())), SAMPLE_VALUE)
      }
    })
  }

  it('reads each argument and payload property at most once', async () => {
    const reads = new Map<string, number>()
    const observe = <T>(value: T, path: string): T => wrapInProxies(value, reads, path)

    const observed = await createSealer(observe(makeKeys(), 'keys'), observe(makeOptions(), 'options'))
    const sealed = await observed.seal(observe(makeValue(), 'value'), observe(makeCallOptions(), 'seal'))
    await observed.unseal(sealed, observe(makeCallOptions(), 'unseal'))

    const pw = { id: 'k1', secret: PASSWORD }
    const legacySealed = await seal(
      observe(makeValue(), 'legacyValue'),
      observe(pw, 'password'),
      observe(makeLegacyOptions(), 'legacySeal'),
    )
    await unseal(legacySealed, observe(makePasswords(), 'passwords'), observe(makeLegacyOptions(), 'legacyUnseal'))

    assertEquals([...reads].filter(([, count]) => count > 1), [])
    for (
      const path of [
        'keys.0.secret',
        'options.aad.1',
        'value.user',
        'seal.aad.0',
        'password.secret',
        'passwords.k1',
        'legacyUnseal.integrity.iterations',
      ]
    ) {
      assertEquals(reads.get(path), 1, path)
    }
  })

  it('snapshots createSealer arguments before the first await', async () => {
    const secret = new Uint8Array(32).fill(1)
    const salt = new Uint8Array(16).fill(2)
    const part = new Uint8Array([3])
    const kdf = { ...PBKDF2, salt, iterations: 2 as number }
    const key = { id: 'k1', secret, kdf }
    const codec = { encode: (v: unknown) => utf8(String(v)), decode: () => 'decoded' }
    const aad = ['tenant', part]
    const algorithm: ['aes-256-gcm' | 'chacha20-poly1305'] = ['aes-256-gcm']
    const options = { algorithm, ttl: 1000, aad, codec, now: () => NOW }

    const creating = createSealer(key, options)
    secret.fill(9)
    salt.fill(9)
    part.fill(9)
    key.id = 'k9'
    kdf.iterations = 3
    aad.push('extra')
    algorithm[0] = 'chacha20-poly1305'
    options.ttl = 5000
    options.now = () => NOW * 2
    codec.encode = mustNotRun
    codec.decode = mustNotRun

    const created = await creating
    const sealed = await created.seal('text')
    assertMatch(sealed, /^Fe26\.3\*k1\*A256GCM\*1800000001000\*/)
    assertEquals(await created.unseal(sealed), 'decoded')

    const original = await createSealer(
      { id: 'k1', secret: new Uint8Array(32).fill(1), kdf: { ...PBKDF2, salt: new Uint8Array(16).fill(2) } },
      { ...OPTIONS, aad: ['tenant', new Uint8Array([3])], codec: bytesCodec, now: () => NOW },
    )
    assertEquals(await original.unseal(sealed), utf8('text'))
  })

  it('snapshots seal and unseal arguments before the first await', async () => {
    const value = { user: 42 }
    const aadPart = new Uint8Array([1, 2, 3])
    const aad = ['request', aadPart]
    const options = { ttl: 5000, aad }
    const sealing = sealer.seal(value, options)
    value.user = 43
    aad[0] = 'changed'
    aadPart.fill(9)
    options.ttl = 9000
    const sealed = await sealing
    assertEquals(sealed.split('*')[3], '1800000005000')

    const unsealPart = new Uint8Array([1, 2, 3])
    const unsealOptions = { aad: ['request', unsealPart] }
    const unsealing = sealer.unseal(sealed, unsealOptions)
    unsealOptions.aad[0] = 'changed'
    unsealPart.fill(9)
    assertEquals(await unsealing, { user: 42 })
  })

  it('snapshots legacy seal and unseal arguments before the first await', async () => {
    const value = { user: 42 }
    const secret = new Uint8Array(32).fill(7)
    const pw = { id: 'k1', secret }
    const options = { ...makeLegacyOptions(), integrity: { ...defaults.integrity } }
    const sealing = seal(value, pw, options)
    value.user = 43
    secret.fill(9)
    pw.id = 'k9'
    options.ttl = 0
    options.encryption.algorithm = 'aes-128-ctr'
    const sealed = await sealing
    assertMatch(sealed, /^Fe26\.2\*k1\*\*[A-Za-z0-9_-]+\*[A-Za-z0-9_-]+\*\d+\*\*/)

    const unsealSecret = new Uint8Array(32).fill(7)
    const unsealOptions = { ...defaults, integrity: { ...defaults.integrity } }
    const unsealing = unseal(sealed, unsealSecret, unsealOptions)
    unsealSecret.fill(9)
    unsealOptions.timestampSkewSec = -1e9
    unsealOptions.integrity.algorithm = 'sha512' as 'sha256'
    assertEquals(await unsealing, { user: 42 })
  })
})
