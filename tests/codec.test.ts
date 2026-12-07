import { assertEquals, assertStrictEquals } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { type Codec, createSealer, json } from 'iron-webcrypto'
import { assertCode, KEY, VALUE } from './helpers.ts'

const NOW = 1_800_000_000_000
const OPTIONS = { algorithm: 'aes-256-gcm', now: () => NOW } as const

/** A codec for values that are bytes already. */
const bytes: Codec = { encode: (value) => value as Uint8Array, decode: (payload) => payload }

const sealer = await createSealer(KEY, OPTIONS)
const byteSealer = await createSealer(KEY, { ...OPTIONS, codec: bytes })

class Point {
  x = 1
}
const cyclic: Record<string, unknown> = {}
cyclic.self = cyclic
const shared = { x: 1 }

describe('json', () => {
  it('is the codec of a sealer that names none', async () => {
    const explicit = await createSealer(KEY, { ...OPTIONS, codec: json })
    assertEquals(await explicit.unseal(await sealer.seal(VALUE)), VALUE)
  })

  const kept: Record<string, unknown> = {
    'null': null,
    'a boolean': false,
    'a number': -1.5e3,
    'a text with characters outside ASCII': 'naïve 🚀 "quoted" *',
    'an empty array': [],
    'nested arrays and objects': { a: [1, [2, { b: null }]], c: { d: {} } },
    'an object that appears twice': [shared, shared],
  }
  for (const [label, value] of Object.entries(kept)) {
    it(`keeps ${label}`, async () => {
      assertEquals(await sealer.unseal(await sealer.seal(value)), value)
    })
  }

  it('leaves out a property whose value is undefined', async () => {
    assertEquals(await sealer.unseal(await sealer.seal({ a: 1, b: undefined })), { a: 1 })
  })

  const refused: Record<string, unknown> = {
    'undefined': undefined,
    'NaN': NaN,
    'Infinity': Infinity,
    'a bigint': 1n,
    'a function': () => 1,
    'a symbol': Symbol('x'),
    'a Date': new Date(0),
    'a Map': new Map(),
    'an instance of a class': new Point(),
    'undefined in an array': [1, undefined],
    'a hole in an array': [1, , 3],
    'a symbol key': { [Symbol('x')]: 1 },
    'a property that is not enumerable': Object.defineProperty({}, 'hidden', { value: 1 }),
    'a structure that contains itself': cyclic,
  }
  for (const [label, value] of Object.entries(refused)) {
    it(`refuses ${label} with ENCODE`, async () => {
      await assertCode(sealer.seal(value), 'ENCODE')
    })
  }

  const undecodable: Record<string, Uint8Array> = {
    'text that is not JSON': new TextEncoder().encode('not JSON'),
    'bytes that are not UTF-8': new Uint8Array([0x22, 0x61, 0xff, 0x62, 0x22]),
    'JSON after a byte-order mark': new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]),
  }
  for (const [label, payload] of Object.entries(undecodable)) {
    it(`rejects a payload of ${label} with DECODE`, async () => {
      await assertCode(sealer.unseal(await byteSealer.seal(payload)), 'DECODE')
    })
  }
})

describe('a codec of the caller', () => {
  it('seals the bytes that it encodes, and decodes the same bytes', async () => {
    const payload = new Uint8Array([0, 1, 2, 253, 254, 255])
    assertEquals(await byteSealer.unseal(await byteSealer.seal(payload)), payload)
  })

  it('may decode asynchronously', async () => {
    const codec: Codec = { encode: json.encode, decode: (payload) => Promise.resolve(json.decode(payload)) }
    const asynchronous = await createSealer(KEY, { ...OPTIONS, codec })
    assertEquals(await asynchronous.unseal(await sealer.seal(VALUE)), VALUE)
  })

  it('rejects an encoder that returns something other than bytes with ENCODE', async () => {
    const codec = { encode: JSON.stringify, decode: JSON.parse } as unknown as Codec
    const textual = await createSealer(KEY, { ...OPTIONS, codec })
    await assertCode(textual.seal(VALUE), 'ENCODE')
  })

  it('reports what the codec threw as the cause of ENCODE and of DECODE', async () => {
    const thrown = new Error('thrown by the codec')
    const failing = await createSealer(KEY, {
      ...OPTIONS,
      codec: {
        encode: () => {
          throw thrown
        },
        decode: () => {
          throw thrown
        },
      },
    })
    assertStrictEquals((await assertCode(failing.seal(VALUE), 'ENCODE')).cause, thrown)
    assertStrictEquals((await assertCode(failing.unseal(await sealer.seal(VALUE)), 'DECODE')).cause, thrown)
  })

  it('is given the payload of a ticket only once the ticket is authentic and has not expired', async () => {
    let decoded = 0
    const codec: Codec = {
      encode: json.encode,
      decode: (payload) => {
        decoded++
        return json.decode(payload)
      },
    }
    let now = NOW
    const counting = await createSealer(KEY, {
      algorithm: 'aes-256-gcm',
      ttl: 1000,
      clockTolerance: 0,
      codec,
      now: () => now,
    })
    const ticket = await counting.seal(VALUE)
    const body = ticket.lastIndexOf('*') + 1
    const altered = ticket.slice(0, body) + (ticket[body] === 'A' ? 'B' : 'A') + ticket.slice(body + 1)

    assertEquals(await counting.unseal(ticket), VALUE)
    await assertCode(counting.unseal(altered), 'INTEGRITY')
    now += 1000
    await assertCode(counting.unseal(ticket), 'EXPIRED')
    assertEquals(decoded, 1)
  })
})
