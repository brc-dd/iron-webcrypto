import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { runInNewContext } from 'node:vm'

import { type Codec, createSealer, json } from 'iron-webcrypto'

import {
  assertIronError,
  bytesCodec,
  flipFirstChar,
  KEY,
  NOW,
  OPTIONS,
  replaceField,
  SAMPLE_VALUE,
  utf8,
} from './helpers.ts'

const sealer = await createSealer(KEY, OPTIONS)
const rawSealer = await createSealer(KEY, { ...OPTIONS, codec: bytesCodec })

class Point {
  x = 1
}
class SubArray extends Array {}
const cyclic: Record<string, unknown> = {}
cyclic.self = cyclic
const cyclicArray: unknown[] = []
cyclicArray.push(cyclicArray)
const shared = { x: 1 }
const sharedArray = [1, 2]
class SubBytes extends Uint8Array {
  override [Symbol.iterator](): ArrayIterator<number> {
    throw new Error('Unexpected iterator call')
  }
}

describe('json codec', () => {
  it('is used by default when codec is omitted', async () => {
    const explicit = await createSealer(KEY, { ...OPTIONS, codec: json })
    assert.deepEqual(await explicit.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })

  it('is frozen', () => {
    assert.equal(Object.isFrozen(json), true)
  })

  it('encodes compact UTF-8 JSON', () => {
    assert.deepEqual(json.encode({ a: 1, b: ['é', null] }), utf8('{"a":1,"b":["é",null]}'))
  })

  it('serializes -0 as 0 and preserves lone surrogates via JSON escaping', async () => {
    assert.deepEqual(json.encode(-0), utf8('0'))
    assert.equal(await sealer.unseal(await sealer.seal('\ud83d')), '\ud83d')
  })

  const accepted: [label: string, value: unknown][] = [
    ['null', null],
    ['boolean', false],
    ['finite number', -1.5e3],
    ['Unicode string with quotes and asterisk', 'naïve 🚀 "quoted" *'],
    ['empty array', []],
    ['nested structures', { a: [1, [2, { b: null }]], c: { d: {} } }],
    ['shared DAG reference', [shared, shared]],
    ['array appearing twice', { a: sharedArray, b: sharedArray }],
    ['non-function toJSON property', { toJSON: 42 }],
  ]
  for (const [label, value] of accepted) {
    it(`round-trips ${label}`, async () => {
      assert.deepEqual(await sealer.unseal(await sealer.seal(value)), value)
    })
  }

  it('round-trips null-prototype object as a plain object', async () => {
    const input = Object.assign(Object.create(null), { a: 1 })
    assert.deepEqual(await sealer.unseal(await sealer.seal(input)), { a: 1 })
  })

  it('emits JSON.rawJSON() values verbatim while keeping ordinary rawJSON objects intact', async () => {
    const rawJSON = (JSON as { rawJSON?: (text: string) => unknown }).rawJSON
    const literal = { rawJSON: '42' }
    const nullProtoLiteral = Object.assign(Object.create(null), { rawJSON: '42' })
    assert.deepEqual(await sealer.unseal(await sealer.seal(literal)), { rawJSON: '42' })
    assert.deepEqual(await sealer.unseal(await sealer.seal(nullProtoLiteral)), { rawJSON: '42' })

    if (typeof rawJSON === 'function') {
      const num = rawJSON('42')
      const flag = rawJSON('false')
      assert.deepEqual(await sealer.unseal(await sealer.seal(num)), 42)
      assert.deepEqual(
        await sealer.unseal(await sealer.seal({ userId: num, active: flag, arr: [num, flag], literal })),
        { userId: 42, active: false, arr: [42, false], literal: { rawJSON: '42' } },
      )
    }
  })

  it('handles proxied arrays with non-trailing length in ownKeys and rejects malformed ones', async () => {
    const reordered = new Proxy([1, 2], { ownKeys: () => ['length', '0', '1'] })
    assert.deepEqual(await sealer.unseal(await sealer.seal(reordered)), [1, 2])

    const extraProp = new Proxy(Object.assign([1], { extra: 2 }), { ownKeys: () => ['length', '0', 'extra'] })
    await assertIronError(sealer.seal(extraProp), 'ENCODE')

    const sparseWithProp = new Proxy(Object.assign([, 2], { extra: 1 }), { ownKeys: () => ['length', '1', 'extra'] })
    await assertIronError(sealer.seal(sparseWithProp), 'ENCODE')
  })

  it('serializes deeply nested objects and arrays iteratively and rejects deep cycles', async () => {
    let deepObj: unknown = 42
    for (let i = 0; i < 5000; i++) deepObj = { i: deepObj }
    const encodedObj = json.encode(deepObj)
    assert.equal(encodedObj.byteLength, 5000 * 6 + 2)

    let deepArr: unknown = 1
    for (let i = 0; i < 5000; i++) deepArr = [deepArr]
    const encodedArr = json.encode(deepArr)
    assert.equal(encodedArr.byteLength, 5000 * 2 + 1)

    const root: { next?: unknown } = {}
    let cur = root
    for (let i = 0; i < 64; i++) {
      const next: { next?: unknown } = {}
      cur.next = next
      cur = next
    }
    cur.next = root
    await assertIronError(sealer.seal(root), 'ENCODE')
  })

  it('round-trips plain objects and arrays created in another realm', async () => {
    const foreign = runInNewContext(
      '({ id: 7, roles: ["admin", { nested: true }], nullProto: Object.assign(Object.create(null), { k: 1 }) })',
    )
    assert.deepEqual(await sealer.unseal(await sealer.seal(foreign)), {
      id: 7,
      roles: ['admin', { nested: true }],
      nullProto: { k: 1 },
    })
  })

  it('rejects non-plain objects and arrays from another realm or with forged null-prototype classes', async () => {
    class NullProtoClass extends null {}
    for (const bad of [
      Object.create(NullProtoClass.prototype),
      Object.setPrototypeOf([1], []),
      Object.setPrototypeOf([1], Object.setPrototypeOf([], null)),
      runInNewContext('new (class A {})()'),
      runInNewContext('new (class X extends Array {})()'),
      runInNewContext('Object.create({})'),
      runInNewContext('new Date()'),
    ]) {
      await assertIronError(sealer.seal(bad), 'ENCODE')
    }
  })

  it('preserves __proto__ as an ordinary own property on encode and decode', async () => {
    const payload = utf8('{"__proto__":{"admin":true}}')
    const decoded = (await sealer.unseal(await rawSealer.seal(payload))) as Record<string, unknown>
    assert.equal(Object.getPrototypeOf(decoded), Object.prototype)
    assert.deepEqual(Object.keys(decoded), ['__proto__'])
    assert.deepEqual(Object.getOwnPropertyDescriptor(decoded, '__proto__')?.value, { admin: true })

    const reEncoded = (await sealer.unseal(await sealer.seal(decoded))) as Record<string, unknown>
    assert.deepEqual(Object.getOwnPropertyDescriptor(reEncoded, '__proto__')?.value, { admin: true })
  })

  it('omits undefined own object properties in any position', async () => {
    assert.deepEqual(await sealer.unseal(await sealer.seal({ a: 1, b: undefined })), { a: 1 })
    assert.deepEqual(await sealer.unseal(await sealer.seal({ a: undefined, b: 1 })), { b: 1 })
    assert.deepEqual(await sealer.unseal(await sealer.seal({ a: 1, b: undefined, c: 2 })), { a: 1, c: 2 })
    assert.deepEqual(await sealer.unseal(await sealer.seal({ a: undefined })), {})
  })

  it('reads each property of an encoded object at most once', () => {
    let reads = 0
    const obj = {
      get a() {
        reads++
        return 1
      },
    }
    assert.deepEqual(json.encode(obj), utf8('{"a":1}'))
    assert.equal(reads, 1)
  })

  const rejected: [label: string, value: unknown][] = [
    ['undefined', undefined],
    ['NaN', NaN],
    ['Infinity', Infinity],
    ['-Infinity', -Infinity],
    ['bigint', 1n],
    ['function', () => 1],
    ['symbol', Symbol('x')],
    ['Date', new Date(0)],
    ['Map', new Map()],
    ['class instance', new Point()],
    ['boxed Number', new Number(1)],
    ['undefined array element', [1, undefined]],
    ['sparse array', [1, , 3]],
    ['Array subclass', SubArray.of(1, 2)],
    ['array with extra property', Object.assign([1, 2], { total: 3 })],
    ['sparse array with extra property', Object.assign([1, , 3], { extra: 1 })],
    ['array with toJSON', Object.assign([1, 2], { toJSON: () => 'replaced' })],
    ['object with toJSON method', { toJSON: () => 'replaced' }],
    ['null-prototype object with toJSON method', Object.assign(Object.create(null), { toJSON: () => 'replaced' })],
    ['symbol-keyed property', { [Symbol('x')]: 1 }],
    ['non-enumerable property', Object.defineProperty({}, 'hidden', { value: 1 })],
    ['circular object', cyclic],
    ['circular array', cyclicArray],
    ['nested NaN', { a: [1, { b: [2, NaN] }] }],
    ['nested function', [{ a: { b: () => 1 } }]],
    ['nested symbol key', { a: [{ [Symbol('x')]: 1 }] }],
  ]
  for (const [label, value] of rejected) {
    it(`rejects ${label} with ENCODE`, async () => {
      await assertIronError(sealer.seal(value), 'ENCODE')
    })
  }

  it('throws TypeError directly from json.encode on unsupported values', () => {
    assert.throws(() => json.encode(new Date(0)), { name: 'TypeError', message: 'Value is not JSON-serializable' })
    assert.throws(() => json.encode(cyclic), { name: 'TypeError', message: 'Value contains a circular reference' })
  })

  const undecodable: [label: string, payload: Uint8Array][] = [
    ['non-JSON text', utf8('not JSON')],
    ['invalid UTF-8 bytes', new Uint8Array([0x22, 0x61, 0xff, 0x62, 0x22])],
    ['JSON prefixed with UTF-8 BOM', new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])],
  ]
  for (const [label, payload] of undecodable) {
    it(`rejects ${label} with DECODE and hides payload in cause`, async () => {
      const error = await assertIronError(sealer.unseal(await rawSealer.seal(payload)), 'DECODE')
      assert.ok(error.cause instanceof SyntaxError)
      assert.deepEqual([error.cause.message, error.cause.cause], ['Payload is not valid JSON', undefined])
    })
  }
})

describe('custom codecs', () => {
  it('receive a payload backed by an exact-sized buffer', async () => {
    const view = new Uint8Array([9, 9, 1, 2, 3, 9]).subarray(2, 5)
    const payload = (await rawSealer.unseal(await rawSealer.seal(view))) as Uint8Array
    assert.deepEqual(payload, new Uint8Array([1, 2, 3]))
    assert.deepEqual([payload.byteOffset, payload.buffer.byteLength], [0, 3])
  })

  it('copies the viewed bytes of a Uint8Array subclass without invoking Symbol.iterator', async () => {
    const codec: Codec = { encode: () => new SubBytes([9, 1, 2, 3, 9]).subarray(1, 4), decode: (p) => p }
    const custom = await createSealer(KEY, { ...OPTIONS, codec })
    assert.deepEqual(await custom.unseal(await custom.seal(null)), new Uint8Array([1, 2, 3]))
  })

  it('copies an in-bounds resizable ArrayBuffer view returned by encode', async () => {
    const buffer = new ArrayBuffer(8, { maxByteLength: 16 })
    const view = new Uint8Array(buffer, 2, 3)
    view.set([4, 5, 6])
    const custom = await createSealer(KEY, { ...OPTIONS, codec: { encode: () => view, decode: (p) => p } })
    assert.deepEqual(await custom.unseal(await custom.seal(null)), new Uint8Array([4, 5, 6]))
  })

  it('copies a cross-realm Uint8Array returned by encode', async () => {
    const foreignBytes = runInNewContext('Uint8Array.from([7, 8, 9])')
    const custom = await createSealer(KEY, { ...OPTIONS, codec: { encode: () => foreignBytes, decode: (p) => p } })
    assert.deepEqual(await custom.unseal(await custom.seal(null)), new Uint8Array([7, 8, 9]))
  })

  it('can reuse a single encode buffer across concurrent calls', async () => {
    const sharedBuf = new Uint8Array(4)
    const codec: Codec = { encode: (v) => sharedBuf.fill(v as number), decode: (p) => p[0] }
    const custom = await createSealer(KEY, { ...OPTIONS, codec })
    const tickets = await Promise.all([custom.seal(1), custom.seal(2)])
    assert.deepEqual(await Promise.all(tickets.map((t) => custom.unseal(t))), [1, 2])
  })

  it('bind `this` to the codec instance', async () => {
    class PrefixCodec implements Codec {
      prefix = 'v1:'
      encode(value: unknown) {
        return new TextEncoder().encode(this.prefix + String(value))
      }
      decode(payload: Uint8Array) {
        return new TextDecoder().decode(payload).slice(this.prefix.length)
      }
    }
    const custom = await createSealer(KEY, { ...OPTIONS, codec: new PrefixCodec() })
    assert.deepEqual(await custom.unseal(await custom.seal('hello')), 'hello')
  })

  it('support async decode', async () => {
    const codec: Codec = { encode: json.encode, decode: (p) => Promise.resolve(json.decode(p)) }
    const custom = await createSealer(KEY, { ...OPTIONS, codec })
    assert.deepEqual(await custom.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })

  const badEncoders: [label: string, encode: (value: unknown) => unknown][] = [
    ['string', (value) => JSON.stringify(value)],
    ['promise', (value) => Promise.resolve(json.encode(value))],
    [
      'detached Uint8Array',
      () => {
        const buf = new Uint8Array(4)
        structuredClone(buf.buffer, { transfer: [buf.buffer] })
        return buf
      },
    ],
    [
      'out-of-bounds resizable Uint8Array',
      () => {
        const buf = new ArrayBuffer(16, { maxByteLength: 32 })
        const view = new Uint8Array(buf, 8, 4)
        buf.resize(4)
        return view
      },
    ],
  ]
  for (const [label, encode] of badEncoders) {
    it(`rejects encode returning ${label} with ENCODE`, async () => {
      const broken = await createSealer(KEY, { ...OPTIONS, codec: { encode, decode: json.decode } as Codec })
      await assertIronError(broken.seal(SAMPLE_VALUE), 'ENCODE')
    })
  }

  it('wraps thrown or rejected codec errors with cause preserved', async () => {
    const thrown = new Error('codec boom')
    const fail = () => {
      throw thrown
    }
    const ticket = await sealer.seal(SAMPLE_VALUE)
    const throwing = await createSealer(KEY, { ...OPTIONS, codec: { encode: fail, decode: fail } })
    assert.equal((await assertIronError(throwing.seal(SAMPLE_VALUE), 'ENCODE')).cause, thrown)
    assert.equal((await assertIronError(throwing.unseal(ticket), 'DECODE')).cause, thrown)

    const rejecting = await createSealer(KEY, {
      ...OPTIONS,
      codec: { encode: json.encode, decode: () => Promise.reject(thrown) },
    })
    assert.equal((await assertIronError(rejecting.unseal(ticket), 'DECODE')).cause, thrown)
  })

  it('invokes decode only for authentic, unexpired tickets', async () => {
    let calls = 0
    let now = NOW
    const codec: Codec = {
      encode: json.encode,
      decode: (payload) => {
        calls++
        return json.decode(payload)
      },
    }
    const counting = await createSealer(KEY, { ...OPTIONS, ttl: 1000, clockTolerance: 0, now: () => now, codec })
    const rawCounting = await createSealer(KEY, { ...OPTIONS, ttl: 1000, now: () => now, codec: bytesCodec })
    const ticket = await counting.seal(SAMPLE_VALUE)
    const invalidJsonTicket = await rawCounting.seal(utf8('not json'))

    assert.deepEqual(await counting.unseal(ticket), SAMPLE_VALUE)
    await assertIronError(counting.unseal(replaceField(ticket, 5, flipFirstChar)), 'INTEGRITY')
    now += 1000
    await assertIronError(counting.unseal(ticket), 'EXPIRED')
    await assertIronError(counting.unseal(invalidJsonTicket), 'EXPIRED')
    assert.equal(calls, 1)
  })
})
