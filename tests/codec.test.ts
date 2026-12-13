import { assertEquals, assertStrictEquals, assertThrows } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { type Codec, createSealer, json } from 'iron-webcrypto'
import { assertIronError, bytesCodec, flipFirstChar, KEY, NOW, SAMPLE_VALUE, utf8 } from './helpers.ts'

const OPTIONS = { algorithm: 'aes-256-gcm', now: () => NOW } as const
const sealer = await createSealer(KEY, OPTIONS)
const rawSealer = await createSealer(KEY, { ...OPTIONS, codec: bytesCodec })

class Point {
  x = 1
}
class SubArray extends Array {}
const cyclic: Record<string, unknown> = {}
cyclic.self = cyclic
const shared = { x: 1 }

describe('json codec', () => {
  it('is the default codec and is frozen', async () => {
    assertStrictEquals(Object.isFrozen(json), true)
    const explicit = await createSealer(KEY, { ...OPTIONS, codec: json })
    assertEquals(await explicit.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })

  it('encodes compact UTF-8 JSON', () => {
    assertEquals(json.encode({ a: 1, b: ['é', null] }), utf8('{"a":1,"b":["é",null]}'))
  })

  const accepted: [label: string, value: unknown][] = [
    ['null', null],
    ['boolean', false],
    ['finite number', -1.5e3],
    ['Unicode string with quotes and asterisk', 'naïve 🚀 "quoted" *'],
    ['empty array', []],
    ['nested structures', { a: [1, [2, { b: null }]], c: { d: {} } }],
    ['shared (non-cyclic) object references', [shared, shared]],
  ]
  for (const [label, value] of accepted) {
    it(`round-trips ${label}`, async () => {
      assertEquals(await sealer.unseal(await sealer.seal(value)), value)
    })
  }

  it('omits object properties whose value is undefined', async () => {
    assertEquals(await sealer.unseal(await sealer.seal({ a: 1, b: undefined })), { a: 1 })
  })

  const rejected: [label: string, value: unknown][] = [
    ['undefined', undefined],
    ['NaN', NaN],
    ['Infinity', Infinity],
    ['bigint', 1n],
    ['function', () => 1],
    ['symbol', Symbol('x')],
    ['Date', new Date(0)],
    ['Map', new Map()],
    ['class instance', new Point()],
    ['undefined in array', [1, undefined]],
    ['sparse array hole', [1, , 3]],
    ['array subclass', SubArray.of(1, 2)],
    ['array with extra property', Object.assign([1, 2], { total: 3 })],
    ['array with hole and extra property', Object.assign([1, , 3], { extra: 1 })],
    ['array with toJSON', Object.assign([1, 2], { toJSON: () => 'replaced' })],
    ['object with toJSON', { toJSON: () => 'replaced' }],
    ['symbol property key', { [Symbol('x')]: 1 }],
    ['non-enumerable property', Object.defineProperty({}, 'hidden', { value: 1 })],
    ['cyclic object', cyclic],
    ['nested NaN', { a: [1, { b: [2, NaN] }] }],
    ['nested function', [{ a: { b: () => 1 } }]],
    ['nested symbol key', { a: [{ [Symbol('x')]: 1 }] }],
  ]
  for (const [label, value] of rejected) {
    it(`rejects ${label} with ENCODE`, async () => {
      await assertIronError(sealer.seal(value), 'ENCODE')
    })
  }

  it('throws TypeError when encoding unsupported values directly', () => {
    assertThrows(() => json.encode(new Date(0)), TypeError, 'The value is not JSON serializable')
  })

  const undecodable: [label: string, payload: Uint8Array][] = [
    ['non-JSON text', utf8('not JSON')],
    ['invalid UTF-8 bytes', new Uint8Array([0x22, 0x61, 0xff, 0x62, 0x22])],
    ['JSON prefixed with UTF-8 BOM', new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])],
  ]
  for (const [label, payload] of undecodable) {
    it(`rejects ${label} with DECODE`, async () => {
      await assertIronError(sealer.unseal(await rawSealer.seal(payload)), 'DECODE')
    })
  }

  it('uses a fixed SyntaxError message without leaking payload bytes', async () => {
    const secretPayload = utf8('secret-payload')
    for (
      const bad of [secretPayload, new Uint8Array([0x22, 0xff, 0x22]), 'text' as unknown as Uint8Array<ArrayBuffer>]
    ) {
      assertEquals(assertThrows(() => json.decode(bad), SyntaxError).message, 'The payload is not JSON')
    }
    const err = await assertIronError(sealer.unseal(await rawSealer.seal(secretPayload)), 'DECODE')
    assertEquals((err.cause as Error).message, 'The payload is not JSON')
  })
})

describe('custom codec', () => {
  it('round-trips raw bytes and isolates subarray views on decode', async () => {
    const view = new Uint8Array(new Uint8Array([9, 9, 1, 2, 3, 9]).buffer, 2, 3)
    const out = await rawSealer.unseal(await rawSealer.seal(view)) as Uint8Array
    assertEquals(out, new Uint8Array([1, 2, 3]))
    assertEquals([out.byteOffset, out.buffer.byteLength], [0, 3])
  })

  it('copies encoded bytes immediately so encoders can safely reuse buffers', async () => {
    const scratch = new Uint8Array(4)
    const reusing: Codec = { encode: (v) => scratch.fill(v as number), decode: (p) => p[0] }
    const s = await createSealer(KEY, { ...OPTIONS, codec: reusing })
    const [t1, t2] = await Promise.all([s.seal(1), s.seal(2)])
    assertEquals([await s.unseal(t1), await s.unseal(t2)], [1, 2])
  })

  it('preserves `this` binding on codec methods', async () => {
    class PrefixCodec implements Codec {
      prefix = 'v1:'
      encode(value: unknown) {
        return new TextEncoder().encode(this.prefix + value)
      }
      decode(payload: Uint8Array) {
        return new TextDecoder().decode(payload).slice(this.prefix.length)
      }
    }
    const s = await createSealer(KEY, { ...OPTIONS, codec: new PrefixCodec() })
    assertEquals(await s.unseal(await s.seal('hello')), 'hello')
  })

  it('supports async decode and wraps rejections as DECODE', async () => {
    const asyncOk = await createSealer(KEY, {
      ...OPTIONS,
      codec: { encode: json.encode, decode: (p) => Promise.resolve(json.decode(p)) },
    })
    assertEquals(await asyncOk.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)

    const asyncFail = await createSealer(KEY, {
      ...OPTIONS,
      codec: { encode: json.encode, decode: () => Promise.reject(new Error('boom')) },
    })
    await assertIronError(asyncFail.unseal(await sealer.seal(SAMPLE_VALUE)), 'DECODE')
  })

  it('rejects non-Uint8Array or Promise return values from encode with ENCODE', async () => {
    const stringCodec = { encode: JSON.stringify, decode: JSON.parse } as unknown as Codec
    const promiseCodec = {
      encode: (v: unknown) => Promise.resolve(json.encode(v)),
      decode: json.decode,
    } as unknown as Codec
    for (const codec of [stringCodec, promiseCodec]) {
      const s = await createSealer(KEY, { ...OPTIONS, codec })
      await assertIronError(s.seal(SAMPLE_VALUE), 'ENCODE')
    }
  })

  it('preserves thrown errors as cause on ENCODE and DECODE', async () => {
    const boom = new Error('codec failure')
    const s = await createSealer(KEY, {
      ...OPTIONS,
      codec: {
        encode: () => {
          throw boom
        },
        decode: () => {
          throw boom
        },
      },
    })
    assertStrictEquals((await assertIronError(s.seal(SAMPLE_VALUE), 'ENCODE')).cause, boom)
    assertStrictEquals((await assertIronError(s.unseal(await sealer.seal(SAMPLE_VALUE)), 'DECODE')).cause, boom)
  })

  it('invokes decode only after authentication and expiration checks pass', async () => {
    let calls = 0
    let now = NOW
    const s = await createSealer(KEY, {
      algorithm: 'aes-256-gcm',
      ttl: 1000,
      clockTolerance: 0,
      now: () => now,
      codec: {
        encode: json.encode,
        decode: (p) => {
          calls++
          return json.decode(p)
        },
      },
    })
    const ticket = await s.seal(SAMPLE_VALUE)
    const bodyStart = ticket.lastIndexOf('*') + 1
    const tampered = ticket.slice(0, bodyStart) + flipFirstChar(ticket.slice(bodyStart))

    assertEquals(await s.unseal(ticket), SAMPLE_VALUE)
    await assertIronError(s.unseal(tampered), 'INTEGRITY')
    now += 1000
    await assertIronError(s.unseal(ticket), 'EXPIRED')
    assertEquals(calls, 1)
  })
})
