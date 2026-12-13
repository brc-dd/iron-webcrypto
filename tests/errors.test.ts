import { assert, assertEquals, assertMatch, assertRejects } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { createSealer, IronError, type Key, type SealerOptions } from 'iron-webcrypto'
import { defaults, seal, type SealOptions, unseal } from 'iron-webcrypto/legacy'
import {
  ARGON2,
  assertIronError,
  bytesCodec,
  DEFAULT_ALG,
  KEY,
  NOW,
  PASSWORD,
  PBKDF2,
  SAMPLE_VALUE,
  utf8,
} from './helpers.ts'

const sealer = await createSealer({ ...KEY, id: 'k1' }, { ...DEFAULT_ALG, ttl: 1000, now: () => NOW })
const ticket = await sealer.seal(SAMPLE_VALUE)
const legacyTicket = await seal(SAMPLE_VALUE, { id: 'k1', secret: PASSWORD }, defaults)

function mustNotRun(): never {
  throw new Error('caller code ran unexpectedly')
}

function detachedBytes(): Uint8Array {
  const view = new Uint8Array(32).fill(7)
  structuredClone(view.buffer, { transfer: [view.buffer] })
  return view
}

const SAMPLE_KINDS: Record<string, () => unknown> = {
  'undefined': () => undefined,
  'null': () => null,
  'boolean': () => true,
  'number': () => 5,
  'bigint': () => 5n,
  'string': () => 'text',
  'symbol': () => Symbol('s'),
  'function': () => () => 1,
  'object with throwing toString/valueOf': () => ({ toString: mustNotRun, valueOf: mustNotRun }),
  'array': () => [1],
  'Date': () => new Date(0),
  'String object': () => new String('text'),
  'Number object': () => new Number(5),
  'Uint8Array': () => new Uint8Array(32).fill(7),
  'ArrayBuffer': () => new ArrayBuffer(32),
  'Proxy of Uint8Array': () => new Proxy(new Uint8Array(32).fill(7), {}),
  'Object.create(Uint8Array.prototype)': () => Object.create(Uint8Array.prototype),
  'detached Uint8Array': detachedBytes,
}

type KindCheck = (v: unknown) => boolean
const isUndef: KindCheck = (v) => v === undefined
const isStr: KindCheck = (v) => typeof v === 'string'
const isNum: KindCheck = (v) => typeof v === 'number'
const isFn: KindCheck = (v) => typeof v === 'function'
const isArr: KindCheck = (v) => Array.isArray(v)
const isObj: KindCheck = (v) => typeof v === 'object' && v !== null && !Array.isArray(v) && !ArrayBuffer.isView(v)
const isBytes: KindCheck = (v) => ArrayBuffer.isView(v) && v instanceof Uint8Array && v.length > 0
const anyOf = (...checks: KindCheck[]): KindCheck => (v) => checks.some((fn) => fn(v))

type ParamSlot = [accepts: KindCheck, message: RegExp, invoke: (v: unknown) => Promise<unknown>]

const create = (key: object, opts: object = {}) => createSealer({ ...KEY, ...key } as Key, { ...DEFAULT_ALG, ...opts })
const withPbkdf2 = (kdf: object) => create({ kdf: { ...PBKDF2, ...kdf } })
const withClock = (now: unknown) => create({ id: 'k1' }, { ttl: 1000, now: () => now })
const rawSealer = await create({}, { codec: bytesCodec })

const AAD_RE = /^aad must be a string, a Uint8Array, or a list of them$/
const OPTS_RE = /^options must be an object$/
const CLOCK_RE = /^now must return the time in milliseconds, not /

const MAIN_SLOTS: Record<string, ParamSlot> = {
  'keys': [isObj, /^A key must be an object$/, (v) => createSealer(v as Key, DEFAULT_ALG)],
  'key list item': [isObj, /^A key must be an object$/, (v) => createSealer([KEY, v as Key], DEFAULT_ALG)],
  'key.id': [anyOf(isUndef, isStr), /^A key id must be at most 32 characters .*, not /, (id) => create({ id })],
  'key.secret': [
    anyOf(isStr, isBytes),
    /^secret must be a string, a Uint8Array or a CryptoKey$/,
    (secret) => create({ secret }),
  ],
  'key.kdf': [
    anyOf(isStr, isObj),
    /^kdf must be the name of an HKDF or the settings .*, not /,
    (kdf) => create({ kdf }),
  ],
  'kdf.name': [isStr, /^kdf\.name must be the name of a PBKDF2 or of an Argon2, not /, (name) => withPbkdf2({ name })],
  'kdf.salt': [anyOf(isStr, isBytes), /^salt must be a string or a Uint8Array$/, (salt) => withPbkdf2({ salt })],
  'pbkdf2.iterations': [
    isNum,
    /^iterations must be a positive integer, not /,
    (iterations) => withPbkdf2({ iterations }),
  ],
  'kdf.ticketKdf': [
    isStr,
    /^kdf\.ticketKdf must be the name of an HKDF, not /,
    (ticketKdf) => withPbkdf2({ ticketKdf }),
  ],
  'argon2.memory': [
    isNum,
    /^memory must be a positive integer, not /,
    (memory) => create({ kdf: { ...ARGON2, memory } }),
  ],
  'argon2.passes': [
    isNum,
    /^passes must be a positive integer, not /,
    (passes) => create({ kdf: { ...ARGON2, passes } }),
  ],
  'argon2.parallelism': [
    isNum,
    /^parallelism must be a positive integer, not /,
    (parallelism) => create({ kdf: { ...ARGON2, parallelism } }),
  ],
  'options': [isObj, OPTS_RE, (v) => createSealer(KEY, v as SealerOptions)],
  'options.algorithm': [
    anyOf(isStr, isArr),
    /^algorithm must be the name of an algorithm, not /,
    (algorithm) => create({}, { algorithm }),
  ],
  'options.algorithm[1]': [
    isStr,
    /^algorithm must be the name of an algorithm, not /,
    (alg) => create({}, { algorithm: ['aes-256-gcm', alg] }),
  ],
  'options.ttl': [anyOf(isUndef, isNum), /^ttl must be a non-negative integer, not /, (ttl) => create({}, { ttl })],
  'options.clockTolerance': [
    anyOf(isUndef, isNum),
    /^clockTolerance must be a non-negative integer, not /,
    (clockTolerance) => create({}, { clockTolerance }),
  ],
  'options.maxLength': [
    anyOf(isUndef, isNum),
    /^maxLength must be a non-negative integer, not /,
    (maxLength) => create({}, { maxLength }),
  ],
  'options.aad': [anyOf(isUndef, isStr, isBytes, isArr), AAD_RE, (aad) => create({}, { aad })],
  'options.aad[1]': [anyOf(isStr, isBytes), AAD_RE, (part) => create({}, { aad: ['tenant', part] })],
  'options.codec': [isUndef, /^codec must have an encode and a decode function$/, (codec) => create({}, { codec })],
  'codec.encode': [
    isFn,
    /^codec must have an encode and a decode function$/,
    (encode) => create({}, { codec: { encode, decode: () => 1 } }),
  ],
  'options.now': [anyOf(isUndef, isFn), /^now must be a function$/, (now) => create({}, { now })],
  'now() in seal': [isNum, CLOCK_RE, async (v) => (await withClock(v)).seal(SAMPLE_VALUE)],
  'now() in unseal': [isNum, CLOCK_RE, async (v) => (await withClock(v)).unseal(ticket)],
  'seal options': [anyOf(isUndef, isObj), OPTS_RE, (v) => sealer.seal(SAMPLE_VALUE, v as object)],
  'seal options.ttl': [
    anyOf(isUndef, isNum),
    /^ttl must be a non-negative integer, not /,
    (ttl) => sealer.seal(SAMPLE_VALUE, { ttl } as object),
  ],
  'seal options.aad': [
    anyOf(isUndef, isStr, isBytes, isArr),
    AAD_RE,
    (aad) => sealer.seal(SAMPLE_VALUE, { aad } as object),
  ],
  'unseal options': [anyOf(isUndef, isObj), OPTS_RE, (v) => sealer.unseal(ticket, v as object)],
  'unseal options.aad': [
    anyOf(isUndef, isStr, isBytes, isArr),
    AAD_RE,
    (aad) => sealer.unseal(ticket, { aad } as object),
  ],
}

const legacyOpts = (changes: object, step: object = {}): SealOptions => ({
  ...defaults,
  encryption: { ...defaults.encryption, ...step },
  integrity: { ...defaults.integrity, ...step },
  ...changes,
})
const legacySeal = (changes: object, step: object = {}) => seal(SAMPLE_VALUE, PASSWORD, legacyOpts(changes, step))
const legacyUnseal = (changes: object, step: object = {}) => unseal(legacyTicket, PASSWORD, legacyOpts(changes, step))

const LEGACY_SLOTS: Record<string, ParamSlot> = {
  'seal options': [isObj, /^Bad options$/, (v) => seal(SAMPLE_VALUE, PASSWORD, v as SealOptions)],
  'unseal options': [isObj, /^Bad options$/, (v) => unseal(legacyTicket, PASSWORD, v as SealOptions)],
  'options.encryption': [isObj, /^Bad options$/, (encryption) => legacySeal({ encryption })],
  'options.integrity': [isObj, /^Bad options$/, (integrity) => legacyUnseal({ integrity })],
  'step.algorithm': [isStr, /^Unknown algorithm: /, (algorithm) => legacySeal({}, { algorithm })],
  'step.minPasswordlength': [
    isNum,
    /^Bad options: minPasswordlength$/,
    (minPasswordlength) => legacyUnseal({}, { minPasswordlength }),
  ],
  'step.iterations': [isNum, /^Bad options: iterations$/, (iterations) => legacyUnseal({}, { iterations })],
  'step.saltBits': [
    isNum,
    /^Bad options: saltBits$|^Missing salt and saltBits options$/,
    (saltBits) => legacySeal({}, { saltBits }),
  ],
  'options.ttl': [anyOf(isUndef, isNum), /^Bad options: ttl$/, (ttl) => legacySeal({ ttl })],
  'seal localtimeOffsetMsec': [
    anyOf(isUndef, isNum),
    /^Bad options: localtimeOffsetMsec$/,
    (localtimeOffsetMsec) => legacySeal({ localtimeOffsetMsec }),
  ],
  'unseal localtimeOffsetMsec': [
    anyOf(isUndef, isNum),
    /^Bad options: localtimeOffsetMsec$/,
    (localtimeOffsetMsec) => legacyUnseal({ localtimeOffsetMsec }),
  ],
  'options.timestampSkewSec': [
    isNum,
    /^Bad options: timestampSkewSec$/,
    (timestampSkewSec) => legacyUnseal({ timestampSkewSec }),
  ],
  'options.encode': [anyOf(isUndef, isFn), /^Bad options: encode$/, (encode) => legacySeal({ encode })],
  'options.decode': [anyOf(isUndef, isFn), /^Bad options: decode$/, (decode) => legacyUnseal({ decode })],
  'seal password': [anyOf(isStr, isBytes, isObj), /^Empty password$/, (p) => seal(SAMPLE_VALUE, p as string, defaults)],
  'unseal password': [
    anyOf(isStr, isBytes, isObj),
    /^Empty password$/,
    (p) => unseal(legacyTicket, p as string, defaults),
  ],
  'password.secret': [
    anyOf(isStr, isBytes),
    /^Empty password$/,
    (secret) => seal(SAMPLE_VALUE, { secret } as { secret: string }, defaults),
  ],
  'password.encryption': [
    anyOf(isStr, isBytes),
    /^Empty password$/,
    (encryption) =>
      seal(SAMPLE_VALUE, { encryption, integrity: PASSWORD } as { encryption: string; integrity: string }, defaults),
  ],
  'password.id': [
    anyOf(isUndef, isStr),
    /^Invalid password id$/,
    (id) => seal(SAMPLE_VALUE, { id, secret: PASSWORD } as { id: string; secret: string }, defaults),
  ],
}

describe('argument type validation matrix', () => {
  for (const [entry, slots] of [['main', MAIN_SLOTS], ['legacy', LEGACY_SLOTS]] as const) {
    for (const [slot, [accepts, pattern, invoke]] of Object.entries(slots)) {
      it(`rejects wrong types with TypeError for ${entry} ${slot}`, async () => {
        let checked = 0
        for (const [label, make] of Object.entries(SAMPLE_KINDS)) {
          if (accepts(make())) continue
          const err = await assertRejects(() => invoke(make()), Error, undefined, label)
          assertEquals(err.constructor, TypeError, `${label}: ${err.constructor.name}: ${err.message}`)
          assertMatch(err.message, pattern, label)
          checked++
        }
        assert(checked >= 7)
      })
    }
  }

  it('rejects non-string tickets with MALFORMED in both entries and returns true from needsReseal', async () => {
    for (const make of Object.values(SAMPLE_KINDS)) {
      if (isStr(make())) continue
      await assertIronError(sealer.unseal(make() as string), 'MALFORMED')
      await assertIronError(unseal(make() as string, PASSWORD, defaults), 'MALFORMED')
      assertEquals(sealer.needsReseal(make() as string), true)
    }
  })
})

describe('error formatting and non-leakage', () => {
  const formatted: [label: string, value: unknown, shown: string][] = [
    ['string', '3600', '"3600"'],
    ['empty string', '', '""'],
    ['string with newline', 'a\nb', '"a\\nb"'],
    ['string > 40 chars', 'x'.repeat(41), `"${'x'.repeat(40)}..."`],
    ['number', -1, '-1'],
    ['NaN', NaN, 'NaN'],
    ['null', null, 'null'],
    ['boolean', true, 'true'],
    ['bigint', 5n, 'a bigint'],
    ['symbol', Symbol('s'), 'a symbol'],
    ['function', () => 1, 'a function'],
    ['array', [1], 'an array'],
    ['object without invoking methods', { toString: mustNotRun, valueOf: mustNotRun }, 'an object'],
  ]
  for (const [label, value, shown] of formatted) {
    it(`formats ${label} as ${shown}`, async () => {
      const err = await assertRejects(() => create({}, { ttl: value }), Error)
      assertEquals(err.message, `ttl must be a non-negative integer, not ${shown}`)
    })
  }

  it('formats named and unnamed keys consistently in UNRECOGNIZED and UNSUPPORTED messages', async () => {
    const named = await create({ id: 'k1' })
    const unnamed = await create({})
    const fromK9 = await (await create({ id: 'k9' })).seal(SAMPLE_VALUE)
    const fromUnnamed = await unnamed.seal(SAMPLE_VALUE)

    assertEquals(
      (await assertIronError(named.unseal(fromK9), 'UNRECOGNIZED')).message,
      'The ticket names the key "k9", which is not listed',
    )
    assertEquals(
      (await assertIronError(named.unseal(fromUnnamed), 'UNRECOGNIZED')).message,
      'The ticket names the key without an id, which is not listed',
    )
    assertEquals(
      (await assertIronError(unnamed.unseal(fromUnnamed.replace('A256GCM', 'a b')), 'UNRECOGNIZED')).message,
      'The ticket names the algorithm "a b", which is not listed',
    )

    const badArgon = { kdf: { ...ARGON2, memory: 1 } }
    assertEquals(
      (await assertIronError(create({ id: 'k1', ...badArgon }), 'UNSUPPORTED')).message,
      'This runtime cannot run the KDF of the key "k1" with these settings',
    )
    assertEquals(
      (await assertIronError(create(badArgon), 'UNSUPPORTED')).message,
      'This runtime cannot run the KDF of the key without an id with these settings',
    )
  })

  const SECRET_MARKER = 'SECRET-MARKER-VALUE'
  const leakScenarios: [label: string, run: () => Promise<unknown>][] = [
    ['short secret', () => create({ secret: SECRET_MARKER })],
    ['ill-formed secret', () => create({ secret: `${SECRET_MARKER}\ud83d` })],
    ['ill-formed salt', () => withPbkdf2({ salt: `${SECRET_MARKER}\ud83d` })],
    ['ill-formed aad', () => create({}, { aad: `${SECRET_MARKER}\ud83d` })],
    ['unserializable value', () => sealer.seal({ a: SECRET_MARKER, b: new Date(0) })],
    ['oversized ticket payload', async () => (await create({}, { maxLength: 100 })).seal(SECRET_MARKER.repeat(9))],
    ['non-JSON payload', async () => sealer.unseal(await rawSealer.seal(utf8(SECRET_MARKER)))],
    ['malformed ticket text', () => sealer.unseal(SECRET_MARKER)],
    [
      'wrong-key ticket',
      async () => sealer.unseal(await (await create({ id: 'k1', secret: SECRET_MARKER.repeat(2) })).seal(SAMPLE_VALUE)),
    ],
    ['short legacy password', () => seal(SAMPLE_VALUE, SECRET_MARKER, defaults)],
    ['unserializable legacy value', () => seal({ a: SECRET_MARKER, b: new Date(0) }, PASSWORD, defaults)],
    [
      'non-JSON legacy payload',
      async () =>
        unseal(await seal(SAMPLE_VALUE, PASSWORD, { ...defaults, encode: () => SECRET_MARKER }), PASSWORD, defaults),
    ],
    ['malformed legacy ticket', () => unseal(SECRET_MARKER, PASSWORD, defaults)],
  ]
  for (const [label, run] of leakScenarios) {
    it(`does not leak sensitive data in error or cause for ${label}`, async () => {
      const err = await assertRejects(run, Error)
      for (const target of [err, err.cause]) {
        if (target instanceof Error) assert(!target.message.includes('SECRET-MARKER'), target.message)
      }
    })
  }

  it('exposes only name and code as own enumerable keys on IronError', async () => {
    const err = await assertIronError(sealer.unseal('not a ticket'), 'MALFORMED')
    assert(err instanceof IronError && !(err instanceof TypeError) && !(err instanceof RangeError))
    assertEquals(Object.keys(err), ['name', 'code'])
  })
})

function wrapProxy<T>(value: T, reads = new Map<string, number>(), path = ''): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value
  return new Proxy(value, {
    get(target, prop, receiver) {
      const key = `${path}.${String(prop)}`
      reads.set(key, (reads.get(key) ?? 0) + 1)
      return wrapProxy(Reflect.get(target, prop, receiver), reads, key)
    },
  })
}

function wrapGetters<T>(value: T): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value
  if (Array.isArray(value)) return value.map(wrapGetters) as T
  const obj = {}
  for (const [k, v] of Object.entries(value)) {
    Object.defineProperty(obj, k, { get: () => wrapGetters(v), enumerable: true })
  }
  return obj as T
}

function deepFreeze<T>(value: T): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value
  Object.values(value).forEach(deepFreeze)
  return Object.freeze(value)
}

describe('proxies, getters, frozen inputs, and mutation isolation', () => {
  const makeKeys = (): [Key, Key] => [
    { id: 'k2', secret: new Uint8Array(32).fill(2), kdf: { ...PBKDF2 } },
    { id: 'k1', ...KEY },
  ]
  const makeOpts = (): SealerOptions => ({
    algorithm: ['aes-256-cbc+hmac-sha256', 'aes-256-gcm'],
    ttl: 1000,
    aad: ['tenant', new Uint8Array([1, 2])],
    now: () => NOW,
  })
  const makeCall = () => ({ aad: ['request', 'user-42'] })
  const makeLegacyHash = () => ({ k1: { secret: PASSWORD }, k0: 'x'.repeat(32) })
  const makeLegacyOpts = () => ({ ...defaults, ttl: 1000, encryption: { ...defaults.encryption } })

  for (
    const [label, wrap] of [['proxies', wrapProxy], ['getters', wrapGetters], ['frozen objects', deepFreeze]] as const
  ) {
    it(`handles arguments wrapped in ${label} across both entries`, async () => {
      const plain = await createSealer(makeKeys(), makeOpts())
      const wrapped = await createSealer(wrap(makeKeys()), wrap(makeOpts()))

      const sealed = await wrapped.seal(wrap(SAMPLE_VALUE), wrap(makeCall()))
      assertMatch(sealed, /^Fe26\.3\*k2\*A256CBC\.HS256\*1800000001000\*/)
      assertEquals(await plain.unseal(sealed, makeCall()), SAMPLE_VALUE)
      assertEquals(await wrapped.unseal(await plain.seal(SAMPLE_VALUE, makeCall()), wrap(makeCall())), SAMPLE_VALUE)
      assertEquals(await wrapped.unseal(ticket, wrap({ aad: undefined })).catch((e) => e.code), 'INTEGRITY')

      const fromLegacy = await seal(wrap(SAMPLE_VALUE), wrap({ id: 'k1', secret: PASSWORD }), wrap(makeLegacyOpts()))
      assertMatch(fromLegacy, /^Fe26\.2\*k1\*/)
      assertEquals(await unseal(fromLegacy, wrap(makeLegacyHash()), wrap(makeLegacyOpts())), SAMPLE_VALUE)
      assertEquals(await unseal(legacyTicket, wrap(makeLegacyHash()), wrap(makeLegacyOpts())), SAMPLE_VALUE)
    })
  }

  it('reads every input property at most once across main and legacy APIs', async () => {
    const reads = new Map<string, number>()
    const s = await createSealer(wrapProxy(makeKeys(), reads, 'keys'), wrapProxy(makeOpts(), reads, 'opts'))
    const t = await s.seal(SAMPLE_VALUE, wrapProxy(makeCall(), reads, 'seal'))
    await s.unseal(t, wrapProxy(makeCall(), reads, 'unseal'))

    const lt = await seal(
      SAMPLE_VALUE,
      wrapProxy({ id: 'k1', secret: PASSWORD }, reads, 'pwd'),
      wrapProxy(makeLegacyOpts(), reads, 'lseal'),
    )
    await unseal(lt, wrapProxy(makeLegacyHash(), reads, 'hash'), wrapProxy(makeLegacyOpts(), reads, 'lunseal'))

    assertEquals([...reads].filter(([, count]) => count > 1), [])
    for (
      const path of [
        'keys.0.secret',
        'opts.aad.1',
        'seal.aad.0',
        'pwd.secret',
        'hash.k1',
        'lunseal.integrity.iterations',
      ]
    ) {
      assertEquals(reads.get(path), 1, path)
    }
  })

  it('snapshots all arguments synchronously before first await in createSealer, seal, unseal, and legacy', async () => {
    const [secret, salt, aadBytes] = [new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), new Uint8Array([3])]
    const kdf = { ...PBKDF2, salt, iterations: 2 as number }
    const key = { id: 'k1', secret, kdf }
    const codec = { encode: (v: unknown) => utf8(String(v)), decode: () => 'decoded' }
    const aad = ['tenant', aadBytes]
    const alg: ['aes-256-gcm'] = ['aes-256-gcm']
    const opts = { algorithm: alg, ttl: 1000, aad, codec, now: () => NOW }

    const creating = createSealer(key, opts)
    secret.fill(9)
    salt.fill(9)
    aadBytes.fill(9)
    key.id = 'k9'
    kdf.iterations = 3
    aad.push('extra')
    ;(alg as string[])[0] = 'chacha20-poly1305'
    opts.ttl = 5000
    opts.now = () => NOW * 2
    codec.encode = mustNotRun
    codec.decode = mustNotRun

    const expected = await createSealer(
      { id: 'k1', secret: new Uint8Array(32).fill(1), kdf: { ...PBKDF2, salt: new Uint8Array(16).fill(2) } },
      {
        ...DEFAULT_ALG,
        aad: ['tenant', new Uint8Array([3])],
        codec: { encode: () => new Uint8Array(), decode: () => 'decoded' },
      },
    )
    const created = await creating
    const t1 = await created.seal('text')
    assertMatch(t1, /^Fe26\.3\*k1\*A256GCM\*1800000001000\*/)
    assertEquals(await expected.unseal(t1), 'decoded')
    assertEquals(await created.unseal(t1), 'decoded')

    const val = { user: 42 }
    const callAad = ['req']
    const callOpts = { ttl: 5000, aad: callAad }
    const sealingP = sealer.seal(val, callOpts)
    val.user = 99
    callAad[0] = 'mutated'
    callOpts.ttl = 9000
    const t2 = await sealingP
    assertEquals(t2.split('*')[3], '1800000005000')

    const unsealOpts = { aad: ['req'] }
    const unsealingP = sealer.unseal(t2, unsealOpts)
    unsealOpts.aad[0] = 'mutated'
    assertEquals(await unsealingP, { user: 42 })

    const buf = new Uint8Array(32).fill(7)
    const pwdObj = { id: 'k1', secret: buf }
    const lval = { user: 42 }
    const lopts = {
      ...defaults,
      ttl: 1000,
      encryption: { ...defaults.encryption },
      integrity: { ...defaults.integrity },
    }
    const lsealingP = seal(lval, pwdObj, lopts)
    buf.fill(9)
    pwdObj.id = 'k9'
    lval.user = 99
    lopts.ttl = 0
    lopts.encryption.algorithm = 'aes-128-ctr'
    const lt = await lsealingP
    assertMatch(lt, /^Fe26\.2\*k1\*\*[\w-]+\*[\w-]+\*\d+\*\*/)

    const rawKey = new Uint8Array(32).fill(7)
    const uopts = { ...defaults, integrity: { ...defaults.integrity } }
    const lunsealingP = unseal(lt, rawKey, uopts)
    rawKey.fill(9)
    uopts.timestampSkewSec = -1e9
    uopts.integrity.algorithm = 'sha512' as 'sha256'
    assertEquals(await lunsealingP, { user: 42 })
  })
})
