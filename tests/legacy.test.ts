import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { runInNewContext } from 'node:vm'

import { IronError, type IronErrorCode } from 'iron-webcrypto'
import { defaults, type Password, type password, seal, type SealOptions, unseal } from 'iron-webcrypto/legacy'

import vectors from './fixtures/fe26.2.json' with { type: 'json' }
import {
  type ArgErrorSpec,
  assertArgError,
  assertIronError,
  flipFirstChar,
  LARGE_SIZES,
  nonCanonicalBase64url,
  PASSWORD,
  rejectsWith,
  replaceField,
  reviveHex,
  SAMPLE_VALUE,
  SMALL_SIZES,
  utf8,
} from './helpers.ts'

interface Fe262Vector {
  name: string
  sealedBy: string
  password: unknown
  options?: { encryption?: object; integrity?: object }
  now?: number
  ticket: string
  value: unknown
}

const OTHER_PASSWORD = 'another_password_which_is_just_as_long_as_the_first'
const KEY_BUFFER = new Uint8Array(32).fill(7)
const OTHER_KEY_BUFFER = new Uint8Array(32).fill(8)
const HOUR = 3_600_000

function makeOptions(changes: Partial<SealOptions> = {}, encryption = {}, integrity = {}): SealOptions {
  return {
    ...defaults,
    ...changes,
    encryption: { ...defaults.encryption, ...encryption },
    integrity: { ...defaults.integrity, ...integrity },
  }
}

const CTR_OPTIONS = makeOptions({}, { algorithm: 'aes-128-ctr' })
const sealed = await seal(SAMPLE_VALUE, { id: 'k1', secret: PASSWORD }, makeOptions({ ttl: HOUR }))
const sealedWithoutId = await seal(SAMPLE_VALUE, PASSWORD, defaults)

type RejectionCase = [
  label: string,
  kind: IronErrorCode | ArgErrorSpec[0],
  message: string,
  run: () => Promise<unknown>,
]

function testRejections(cases: RejectionCase[]): void {
  for (const [label, kind, message, run] of cases) {
    it(`rejects ${label} with ${typeof kind === 'string' ? kind : kind.name}: ${message}`, async () => {
      if (typeof kind === 'string') await assertIronError(run(), kind, message)
      else await assertArgError(run(), [kind, message])
    })
  }
}

function toBase64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

/** Seals the sample, mutates the first 6 fields, and re-signs with a valid HMAC. */
async function sealMutated(mutate: (fields: string[]) => void): Promise<string> {
  const fields = (await seal(SAMPLE_VALUE, KEY_BUFFER, defaults)).split('*').slice(0, 6)
  mutate(fields)
  const key = await crypto.subtle.importKey('raw', KEY_BUFFER, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const hmac = await crypto.subtle.sign('HMAC', key, utf8(fields.join('*')))
  return `${fields.join('*')}**${toBase64url(new Uint8Array(hmac))}`
}

describe('Fe26.2 reference vectors', () => {
  for (const vector of vectors as Fe262Vector[]) {
    it(`unseals ${vector.sealedBy} vector: ${vector.name}`, async () => {
      const clock = { localtimeOffsetMsec: vector.now === undefined ? 0 : vector.now - Date.now() }
      const options = makeOptions(clock, vector.options?.encryption, vector.options?.integrity)
      assert.deepEqual(
        await unseal(vector.ticket, reviveHex(vector.password) as Password | password.Hash, options),
        vector.value,
      )
    })
  }
})

describe('defaults', () => {
  it('are deeply frozen', () => {
    assert.deepEqual([defaults, defaults.encryption, defaults.integrity].map(Object.isFrozen), [true, true, true])
  })
})

describe('legacy seal', () => {
  it('writes salts for string passwords, empty salts for buffers, and password id', async () => {
    assert.match(
      await seal(SAMPLE_VALUE, PASSWORD, defaults),
      /^Fe26\.2\*\*[0-9a-f]{64}\*[A-Za-z0-9_-]{22}\*[A-Za-z0-9_-]+\*\*[0-9a-f]{64}\*[A-Za-z0-9_-]{43}$/,
    )
    assert.match(
      await seal(SAMPLE_VALUE, KEY_BUFFER, defaults),
      /^Fe26\.2\*\*\*[A-Za-z0-9_-]{22}\*[A-Za-z0-9_-]+\*\*\*[A-Za-z0-9_-]{43}$/,
    )
    assert.match(sealed, /^Fe26\.2\*k1\*/)
  })

  it('generates fresh salts and IV on every call', async () => {
    const other = await seal(SAMPLE_VALUE, { id: 'k1', secret: PASSWORD }, defaults)
    for (const index of [2, 3, 6]) assert.notDeepEqual(other.split('*')[index], sealed.split('*')[index])
  })

  it('rounds saltBits up to whole bytes', async () => {
    const small = await seal(SAMPLE_VALUE, PASSWORD, makeOptions({}, { saltBits: 12 }, { saltBits: 12 }))
    assert.match(small, /^Fe26\.2\*\*[0-9a-f]{4}\*[A-Za-z0-9_-]{22}\*[A-Za-z0-9_-]+\*\*[0-9a-f]{4}\*[A-Za-z0-9_-]{43}$/)
  })

  it('accepts saltBits of 524,288', async () => {
    const max = await seal(SAMPLE_VALUE, PASSWORD, makeOptions({}, { saltBits: 524_288 }))
    assert.deepEqual(max.split('*')[2]!.length, 131_072)
  })

  it('never mutates caller key buffers', async () => {
    const buf = new Uint8Array(32).fill(5)
    const ticket = await seal(SAMPLE_VALUE, buf, defaults)
    assert.deepEqual(buf, new Uint8Array(32).fill(5))
    assert.deepEqual(await unseal(ticket, buf, defaults), SAMPLE_VALUE)
    assert.deepEqual(buf, new Uint8Array(32).fill(5))
  })

  it('computes expiration from Date.now + localtimeOffsetMsec + ttl', async () => {
    const before = Date.now()
    const ticket = await seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl: 1000, localtimeOffsetMsec: 5000 }))
    const expiration = Number(ticket.split('*')[5])
    assert.ok(before + 6000 <= expiration && expiration <= Date.now() + 6000)
  })

  it('defaults localtimeOffsetMsec to 0 when omitted', async () => {
    const { localtimeOffsetMsec: _, ...withoutOffset } = makeOptions({ ttl: HOUR })
    const before = Date.now()
    const ticket = await seal(SAMPLE_VALUE, PASSWORD, withoutOffset)
    const expiration = Number(ticket.split('*')[5])
    assert.ok(before + HOUR <= expiration && expiration <= Date.now() + HOUR)
    assert.deepEqual(await unseal(ticket, PASSWORD, withoutOffset), SAMPLE_VALUE)
  })

  it('floors fractional localtimeOffsetMsec', async () => {
    const fractional = makeOptions({ ttl: HOUR, localtimeOffsetMsec: 0.5 })
    const fracTicket = await seal(SAMPLE_VALUE, PASSWORD, fractional)
    assert.match(fracTicket.split('*')[5]!, /^\d+$/)
    assert.deepEqual(await unseal(fracTicket, PASSWORD, fractional), SAMPLE_VALUE)
  })

  for (const ttl of [16.1 * 1000, 0.5]) {
    it(`floors the expiration for a fractional ttl of ${ttl}`, async () => {
      const ticket = await seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl }))
      assert.match(ticket.split('*')[5]!, /^\d+$/)
      assert.deepEqual(await unseal(ticket, PASSWORD, defaults), SAMPLE_VALUE)
    })
  }

  for (const value of [0, false, null, '']) {
    it(`round-trips falsy JSON value ${JSON.stringify(value)}`, async () => {
      assert.deepEqual(await unseal(await seal(value, PASSWORD, defaults), PASSWORD, defaults), value)
    })
  }

  for (const base of [defaults, CTR_OPTIONS]) {
    it(`round-trips small and large payloads with ${base.encryption.algorithm}`, async () => {
      const options = { ...base, encode: (v: unknown) => v as string, decode: (t: string) => t }
      for (const size of [...SMALL_SIZES, ...LARGE_SIZES]) {
        const text = 'abcdefghijklmnopqrstuvwxyz0123456789'.repeat(Math.ceil(size / 36)).slice(0, size)
        assert.deepEqual(await unseal(await seal(text, PASSWORD, options), PASSWORD, options), text)
      }
    })
  }

  it('ignores PBKDF2 options for key buffers and unseal-only options', async () => {
    const unused = { saltBits: 'none', iterations: null, minPasswordlength: -1 }
    const bufOpts = makeOptions({}, unused, unused)
    assert.deepEqual(await unseal(await seal(SAMPLE_VALUE, KEY_BUFFER, bufOpts), KEY_BUFFER, bufOpts), SAMPLE_VALUE)

    const sealOpts = makeOptions({ timestampSkewSec: 'bad', decode: 5 } as unknown as SealOptions)
    assert.deepEqual(await unseal(await seal(SAMPLE_VALUE, PASSWORD, sealOpts), PASSWORD, defaults), SAMPLE_VALUE)
  })

  const withStep = (step: object) => () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({}, step, step))
  testRejections([
    ['null options', TypeError, 'Bad options', () => seal(SAMPLE_VALUE, PASSWORD, null as unknown as SealOptions)],
    ['missing steps', TypeError, 'Bad options', () => seal(SAMPLE_VALUE, PASSWORD, { ttl: 0 } as SealOptions)],
    [
      'undefined password',
      TypeError,
      'Empty password',
      () => seal(SAMPLE_VALUE, undefined as unknown as Password, defaults),
    ],
    ['numeric password', TypeError, 'Empty password', () => seal(SAMPLE_VALUE, 5 as unknown as Password, defaults)],
    ['empty string password', RangeError, 'Empty password', () => seal(SAMPLE_VALUE, '', defaults)],
    ['empty Uint8Array password', RangeError, 'Empty password', () => seal(SAMPLE_VALUE, new Uint8Array(), defaults)],
    [
      'password object without secret',
      TypeError,
      'Empty password',
      () => seal(SAMPLE_VALUE, { id: 'k1', secret: undefined as unknown as Password }, defaults),
    ],
    [
      'invalid char in password id',
      RangeError,
      'Invalid password id',
      () => seal(SAMPLE_VALUE, { id: 'a-b', secret: PASSWORD }, defaults),
    ],
    [
      'numeric password id',
      TypeError,
      'Invalid password id',
      () => seal(SAMPLE_VALUE, { id: 5 as unknown as string, secret: PASSWORD }, defaults),
    ],
    [
      'null password id',
      TypeError,
      'Invalid password id',
      () => seal(SAMPLE_VALUE, { id: null as unknown as string, secret: PASSWORD }, defaults),
    ],
    [
      'string ttl',
      TypeError,
      'Bad options: ttl',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl: '3600' as unknown as number })),
    ],
    ['negative ttl', RangeError, 'Bad options: ttl', () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl: -1 }))],
    [
      'overflowing ttl',
      RangeError,
      'Bad options: ttl',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl: Number.MAX_SAFE_INTEGER })),
    ],
    [
      'string localtimeOffsetMsec',
      TypeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ localtimeOffsetMsec: '5' as unknown as number })),
    ],
    [
      'NaN localtimeOffsetMsec',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ localtimeOffsetMsec: NaN })),
    ],
    [
      'localtimeOffsetMsec before Unix epoch',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ localtimeOffsetMsec: -1e15 })),
    ],
    [
      'localtimeOffsetMsec pushing clock >= 2^53',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ localtimeOffsetMsec: Number.MAX_SAFE_INTEGER })),
    ],
    [
      'non-function encode',
      TypeError,
      'Bad options: encode',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ encode: 'JSON.stringify' as unknown as () => string })),
    ],
    [
      'empty integrity step',
      TypeError,
      'Unknown algorithm: undefined',
      () => seal(SAMPLE_VALUE, PASSWORD, { ...defaults, integrity: {} } as SealOptions),
    ],
    ['MAC for encryption', RangeError, 'Unknown algorithm: sha256', withStep({ algorithm: 'sha256' })],
    [
      'inherited property name as algorithm',
      RangeError,
      'Unknown algorithm: toString',
      withStep({ algorithm: 'toString' }),
    ],
    ['array algorithm', TypeError, 'Unknown algorithm: an array', withStep({ algorithm: ['aes-256-cbc'] })],
    ['null minPasswordlength', TypeError, 'Bad options: minPasswordlength', withStep({ minPasswordlength: null })],
    ['negative minPasswordlength', RangeError, 'Bad options: minPasswordlength', withStep({ minPasswordlength: -1 })],
    ['missing saltBits', TypeError, 'Missing salt and saltBits options', withStep({ saltBits: undefined })],
    ['zero saltBits', RangeError, 'Missing salt and saltBits options', withStep({ saltBits: 0 })],
    ['string saltBits', TypeError, 'Bad options: saltBits', withStep({ saltBits: '256' })],
    ['fractional saltBits', RangeError, 'Bad options: saltBits', withStep({ saltBits: 12.5 })],
    ['saltBits above 524,288', RangeError, 'Bad options: saltBits', withStep({ saltBits: 524_289 })],
    ['missing iterations', TypeError, 'Bad options: iterations', withStep({ iterations: undefined })],
    ['string iterations', TypeError, 'Bad options: iterations', withStep({ iterations: '2' })],
    ['zero iterations', RangeError, 'Bad options: iterations', withStep({ iterations: 0 })],
    ['fractional iterations', RangeError, 'Bad options: iterations', withStep({ iterations: 1.5 })],
    ['iterations of 2^32', RangeError, 'Bad options: iterations', withStep({ iterations: 2 ** 32 })],
    [
      'short string password',
      RangeError,
      'Password string too short (min 32 characters required)',
      () => seal(SAMPLE_VALUE, 'short', defaults),
    ],
    [
      'short encryption key buffer',
      RangeError,
      'Key buffer (password) too small',
      () => seal(SAMPLE_VALUE, new Uint8Array(31), defaults),
    ],
    [
      'short integrity key buffer',
      RangeError,
      'Key buffer (password) too small',
      () => seal(SAMPLE_VALUE, { encryption: KEY_BUFFER, integrity: new Uint8Array(31) }, defaults),
    ],
    [
      'oversized encryption key buffer',
      RangeError,
      'Key buffer (password) too large',
      () => seal(SAMPLE_VALUE, KEY_BUFFER, CTR_OPTIONS),
    ],
    ['non-JSON value', 'ENCODE', 'Data is not JSON serializable', () => seal(new Date(0), PASSWORD, defaults)],
    [
      'async encode',
      'ENCODE',
      'Data is not JSON serializable',
      () =>
        seal(
          SAMPLE_VALUE,
          PASSWORD,
          makeOptions({ encode: (() => Promise.resolve('"x"')) as unknown as () => string }),
        ),
    ],
    [
      'encode returning non-string',
      'ENCODE',
      'Data is not JSON serializable',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOptions({ encode: () => 5 as unknown as string })),
    ],
  ])

  it('wraps thrown encode error in ENCODE with cause preserved', async () => {
    const thrown = new Error('encode failure')
    const options = makeOptions({
      encode: () => {
        throw thrown
      },
    })
    assert.equal((await assertIronError(seal(SAMPLE_VALUE, PASSWORD, options), 'ENCODE')).cause, thrown)
  })

  it('rejects a sub-millisecond ttl that floors to epoch 0', async () => {
    let start: number
    let result: Promise<string>
    do {
      start = Date.now()
      result = seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl: 0.5, localtimeOffsetMsec: -start }))
      result.catch(() => {})
    } while (Date.now() !== start)
    await assertArgError(result, [RangeError, 'Bad options: ttl'])
  })
})

describe('legacy unseal', () => {
  const mixed = { encryption: PASSWORD, integrity: KEY_BUFFER }
  const reverseMixed = { encryption: KEY_BUFFER, integrity: PASSWORD }
  const ctrWithBuffers = { encryption: new Uint8Array(16).fill(4), integrity: new Uint8Array(64).fill(5) }
  const twoStrings = { encryption: PASSWORD, integrity: OTHER_PASSWORD }
  const twoBuffers = { encryption: KEY_BUFFER, integrity: OTHER_KEY_BUFFER }

  const roundTrips: [
    label: string,
    sealPassword: Password | password.Secret | password.Specific,
    unsealPassword: Password | password.Hash,
    options?: SealOptions,
  ][] = [
    ['string password with aes-256-cbc', PASSWORD, PASSWORD],
    ['string password with aes-128-ctr', PASSWORD, PASSWORD, CTR_OPTIONS],
    ['32-char string password', 'x'.repeat(32), 'x'.repeat(32)],
    ['key buffer', KEY_BUFFER, KEY_BUFFER],
    [
      '16-byte encryption + 64-byte integrity buffers with aes-128-ctr',
      ctrWithBuffers,
      { default: ctrWithBuffers },
      CTR_OPTIONS,
    ],
    ['password map by id', { id: 'k1', secret: PASSWORD }, { k1: PASSWORD, k0: 'x'.repeat(32) }],
    ['password map with Secret object', { id: 'k1', secret: PASSWORD }, { k1: { secret: PASSWORD } }],
    ['password map default entry', PASSWORD, { default: PASSWORD }],
    ['single password for any ticket id', { id: 'k1', secret: PASSWORD }, PASSWORD],
    ['string encryption + buffer integrity', mixed, { default: mixed }],
    ['buffer encryption + string integrity', reverseMixed, { default: reverseMixed }],
    ['separate string passwords', twoStrings, { default: twoStrings }],
    ['separate key buffers', twoBuffers, { default: twoBuffers }],
  ]
  for (const [label, sealPassword, unsealPassword, options = defaults] of roundTrips) {
    it(`round-trips ${label}`, async () => {
      const ticket = await seal(SAMPLE_VALUE, sealPassword, options)
      assert.deepEqual(await unseal(ticket, unsealPassword, options), SAMPLE_VALUE)
    })
  }

  const readableSecrets: [label: string, make: () => password.Secret][] = [
    [
      'a class getter',
      () =>
        new (class {
          readonly id = 'k1'
          get secret() {
            return PASSWORD
          }
        })(),
    ],
    ['a prototype', () => Object.create({ id: 'k1', secret: PASSWORD })],
    [
      'a Proxy with has and get traps',
      () => {
        const target: Record<PropertyKey, unknown> = { id: 'k1', secret: PASSWORD }
        return new Proxy({}, { has: (_, key) => key in target, get: (_, key) => target[key] }) as password.Secret
      },
    ],
  ]
  for (const [label, make] of readableSecrets) {
    it(`seals with a secret from ${label}`, async () => {
      const ticket = await seal(SAMPLE_VALUE, make(), defaults)
      assert.match(ticket, /^Fe26\.2\*k1\*/)
      assert.deepEqual(await unseal(ticket, PASSWORD, defaults), SAMPLE_VALUE)
    })

    it(`unseals with a secret from ${label} as the entry of the ticket id`, async () => {
      assert.deepEqual(await unseal(sealed, { k1: make() }, defaults), SAMPLE_VALUE)
    })

    it(`unseals with a secret from ${label} as the default entry`, async () => {
      assert.deepEqual(await unseal(sealedWithoutId, { default: make() }, defaults), SAMPLE_VALUE)
    })
  }

  it('uses encryption and integrity when secret is null', async () => {
    const nullSecret = { id: 'k1', secret: null, encryption: PASSWORD, integrity: PASSWORD }
    const ticket = await seal(SAMPLE_VALUE, nullSecret, defaults)
    assert.deepEqual(await unseal(ticket, { k1: nullSecret }, defaults), SAMPLE_VALUE)
  })

  it('preserves leading BOM for custom decode', async () => {
    const options = makeOptions({ encode: (v) => `\ufeff${String(v)}`, decode: (t) => t })
    assert.deepEqual(await unseal(await seal('text', PASSWORD, options), PASSWORD, options), '\ufefftext')
  })

  it('ignores seal-only options', async () => {
    const options = makeOptions({ ttl: 'an hour', encode: 5 } as unknown as SealOptions, { saltBits: 'none' })
    assert.deepEqual(await unseal(sealed, PASSWORD, options), SAMPLE_VALUE)
  })

  const skewCases: [label: string, changes: Partial<SealOptions>, ok: boolean][] = [
    ['49s late with 60s skew', { localtimeOffsetMsec: 50_000 }, true],
    ['69s late with 60s skew', { localtimeOffsetMsec: 70_000 }, false],
    ['29s late with 40.5s skew', { localtimeOffsetMsec: 30_000, timestampSkewSec: 40.5 }, true],
    ['29s late with 20.5s skew', { localtimeOffsetMsec: 30_000, timestampSkewSec: 20.5 }, false],
    ['1s early with -2s skew', { timestampSkewSec: -2 }, false],
  ]
  for (const [label, changes, ok] of skewCases) {
    it(`${ok ? 'accepts' : 'rejects'} ticket ${label}${ok ? '' : ' with EXPIRED: Expired seal'}`, async () => {
      const ticket = await seal(SAMPLE_VALUE, PASSWORD, makeOptions({ ttl: 1000 }))
      const result = unseal(ticket, PASSWORD, makeOptions(changes))
      if (ok) assert.deepEqual(await result, SAMPLE_VALUE)
      else await assertIronError(result, 'EXPIRED', 'Expired seal')
    })
  }

  // `now` is read synchronously when unseal is called; retry in the rare case the clock ticks during the call.
  async function unsealAt(ticket: string, now: number): Promise<unknown> {
    for (;;) {
      const before = Date.now()
      const result = unseal(ticket, KEY_BUFFER, makeOptions({ localtimeOffsetMsec: now - before }))
      if (Date.now() === before) return await result
      await result.catch(() => {})
    }
  }

  it('rejects a ticket whose expiration equals now minus the skew, and accepts one a millisecond later', async () => {
    const expiration = 1_800_000_000_000
    const ticket = await sealMutated((fields) => (fields[5] = String(expiration)))
    const skewMs = defaults.timestampSkewSec * 1000
    await assertIronError(unsealAt(ticket, expiration + skewMs), 'EXPIRED', 'Expired seal')
    assert.deepEqual(await unsealAt(ticket, expiration + skewMs - 1), SAMPLE_VALUE)
  })

  // Sealed by iron-webcrypto 2.0.0 with aes-128-ctr and a 32-byte key buffer (which selected AES-256).
  const oversizedKeyTicket = [
    'Fe26.2',
    '',
    '',
    '3IXKQ8Qckk4_WxvRim18vg',
    '1g1xv5gWCHWfyFiY179g8OdAki-qZMBmhFDVrZF6JMqKJ-NwvBk7',
    '',
    '',
    'gOqNS_eJ9H_iajinSEBbM7Qj47i4G41_Ku1XKc_9j4I',
  ].join('*')

  testRejections([
    [
      '7 components',
      'MALFORMED',
      'Incorrect number of sealed components',
      () => unseal(sealed.split('*').slice(1).join('*'), PASSWORD, defaults),
    ],
    [
      'wrong prefix',
      'MALFORMED',
      'Wrong mac prefix',
      () => unseal(sealed.replace('Fe26.2', 'Fe26.3'), PASSWORD, defaults),
    ],
    [
      'non-numeric expiration',
      'MALFORMED',
      'Invalid expiration',
      () =>
        unseal(
          replaceField(sealed, 5, () => 'abc'),
          PASSWORD,
          defaults,
        ),
    ],
    [
      'leading-zero expiration',
      'MALFORMED',
      'Invalid expiration',
      () =>
        unseal(
          replaceField(sealed, 5, (e) => `0${e}`),
          PASSWORD,
          defaults,
        ),
    ],
    [
      'alphanumeric expiration',
      'MALFORMED',
      'Invalid expiration',
      () =>
        unseal(
          replaceField(sealed, 5, (e) => `${e}a`),
          PASSWORD,
          defaults,
        ),
    ],
    [
      'array ticket',
      'MALFORMED',
      'Incorrect number of sealed components',
      () => unseal([sealed] as unknown as string, PASSWORD, defaults),
    ],
    [
      'boxed String ticket',
      'MALFORMED',
      'Incorrect number of sealed components',
      () => unseal(new String(sealed) as string, PASSWORD, defaults),
    ],
    [
      'invalid expiration before a missing password id',
      'MALFORMED',
      'Invalid expiration',
      () =>
        unseal(
          replaceField(sealed, 5, () => 'abc'),
          { k2: PASSWORD },
          defaults,
        ),
    ],
    [
      'wrong prefix before an invalid expiration',
      'MALFORMED',
      'Wrong mac prefix',
      () =>
        unseal(
          replaceField(
            replaceField(sealed, 5, () => 'abc'),
            0,
            () => 'Fe26.3',
          ),
          PASSWORD,
          defaults,
        ),
    ],
    [
      '7 components before a wrong prefix',
      'MALFORMED',
      'Incorrect number of sealed components',
      () => unseal(sealed.replace('Fe26.2*', 'Fe26.3'), PASSWORD, defaults),
    ],
    [
      'invalid timestampSkewSec before 7 components',
      TypeError,
      'Bad options: timestampSkewSec',
      () =>
        unseal(
          sealed.split('*').slice(1).join('*'),
          PASSWORD,
          makeOptions({ timestampSkewSec: 'x' as unknown as number }),
        ),
    ],
    [
      'invalid decode before a missing password id',
      TypeError,
      'Bad options: decode',
      () => unseal(sealed, { k2: PASSWORD }, makeOptions({ decode: 5 as unknown as () => unknown })),
    ],
    [
      'malformed ticket before password validation',
      'MALFORMED',
      'Incorrect number of sealed components',
      () => unseal('not-a-ticket', 'short', defaults),
    ],
    [
      'missing id in password map',
      'UNRECOGNIZED',
      'Cannot find password: k1',
      () => unseal(sealed, { k2: PASSWORD }, defaults),
    ],
    [
      'Object.prototype id lookup',
      'UNRECOGNIZED',
      'Cannot find password: constructor',
      () =>
        unseal(
          replaceField(sealed, 1, () => 'constructor'),
          { k1: PASSWORD },
          defaults,
        ),
    ],
    [
      'missing default entry',
      'UNRECOGNIZED',
      'Cannot find password: default',
      () => unseal(sealedWithoutId, { k1: PASSWORD }, defaults),
    ],
    [
      'empty string map entry',
      'UNRECOGNIZED',
      'Cannot find password: default',
      () => unseal(sealedWithoutId, { default: '' }, defaults),
    ],
    [
      'inherited map entry',
      'UNRECOGNIZED',
      'Cannot find password: default',
      () => unseal(sealedWithoutId, Object.create({ default: PASSWORD }), defaults),
    ],
    [
      'missing id with non-word characters',
      'UNRECOGNIZED',
      'Cannot find password: [invalid]',
      () =>
        unseal(
          replaceField(sealed, 1, () => 'x\nFAKE LOG \u001b[2K<b>'),
          { default: PASSWORD },
          defaults,
        ),
    ],
    [
      'missing id exceeding 64 characters',
      'UNRECOGNIZED',
      `Cannot find password: ${'a'.repeat(64)}...`,
      () =>
        unseal(
          replaceField(sealed, 1, () => 'a'.repeat(1000)),
          { default: PASSWORD },
          defaults,
        ),
    ],
    [
      'undefined password',
      TypeError,
      'Empty password',
      () => unseal(sealed, undefined as unknown as Password, defaults),
    ],
    ['empty string password', RangeError, 'Empty password', () => unseal(sealed, '', defaults)],
    ['empty key buffer', RangeError, 'Empty password', () => unseal(sealed, new Uint8Array(), defaults)],
    [
      'short string password',
      RangeError,
      'Password string too short (min 32 characters required)',
      () => unseal(sealed, 'short', defaults),
    ],
    [
      'short key buffer',
      RangeError,
      'Key buffer (password) too small',
      () => unseal(sealed, new Uint8Array(31), defaults),
    ],
    ['missing steps', TypeError, 'Bad options', () => unseal(sealed, PASSWORD, { ttl: 0 } as SealOptions)],
    [
      'unknown MAC algorithm',
      RangeError,
      'Unknown algorithm: sha512',
      () => unseal(sealed, PASSWORD, makeOptions({}, {}, { algorithm: 'sha512' })),
    ],
    [
      'zero encryption iterations',
      RangeError,
      'Bad options: iterations',
      () => unseal(sealed, PASSWORD, makeOptions({}, { iterations: 0 })),
    ],
    [
      'undefined timestampSkewSec',
      TypeError,
      'Bad options: timestampSkewSec',
      () => unseal(sealed, PASSWORD, makeOptions({ timestampSkewSec: undefined as unknown as number })),
    ],
    [
      'infinite timestampSkewSec',
      RangeError,
      'Bad options: timestampSkewSec',
      () => unseal(sealed, PASSWORD, makeOptions({ timestampSkewSec: Infinity })),
    ],
    [
      'null localtimeOffsetMsec',
      TypeError,
      'Bad options: localtimeOffsetMsec',
      () => unseal(sealed, PASSWORD, makeOptions({ localtimeOffsetMsec: null as unknown as number })),
    ],
    [
      'infinite localtimeOffsetMsec',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => unseal(sealed, PASSWORD, makeOptions({ localtimeOffsetMsec: -Infinity })),
    ],
    [
      'non-function decode',
      TypeError,
      'Bad options: decode',
      () => unseal(sealed, PASSWORD, makeOptions({ decode: 'JSON.parse' as unknown as () => unknown })),
    ],
    [
      'oversized encryption key buffer',
      RangeError,
      'Key buffer (password) too large',
      () =>
        unseal(
          oversizedKeyTicket,
          Uint8Array.from({ length: 32 }, (_, i) => i),
          CTR_OPTIONS,
        ),
    ],
  ])

  it('unseals a re-signed ticket', async () => {
    assert.deepEqual(await unseal(await sealMutated(() => {}), KEY_BUFFER, defaults), SAMPLE_VALUE)
  })

  const undecryptable: [label: string, mutate: (fields: string[]) => void][] = [
    ['non-base64url IV', (f) => (f[3] = 'not-base64url!')],
    ['padded IV', (f) => (f[3] += '==')],
    ['space in IV', (f) => (f[3] = ` ${f[3]}`)],
    ['8-byte IV', (f) => (f[3] = 'AAAAAAAAAAA')],
    ['24-byte IV', (f) => (f[3] = 'A'.repeat(32))],
    ['truncated ciphertext', (f) => (f[4] = f[4]!.slice(0, -4))],
    ['non-base64url ciphertext', (f) => (f[4] = `${f[4]!.slice(0, -1)}!`)],
    ['newline after ciphertext', (f) => (f[4] += '\n')],
  ]
  for (const [label, mutate] of undecryptable) {
    it(`rejects ${label} under a valid HMAC with INTEGRITY: Bad encrypted value`, async () => {
      const ticket = await sealMutated(mutate)
      const error = await assertIronError(unseal(ticket, KEY_BUFFER, defaults), 'INTEGRITY', 'Bad encrypted value')
      assert.equal(error.cause, undefined)
    })
  }

  const tampered: [label: string, input: string][] = [
    ['changed id', replaceField(sealed, 1, () => 'k2')],
    ['changed encryption salt', replaceField(sealed, 2, flipFirstChar)],
    ['changed IV', replaceField(sealed, 3, flipFirstChar)],
    ['changed ciphertext', replaceField(sealed, 4, flipFirstChar)],
    ['incremented expiration', replaceField(sealed, 5, (e) => String(Number(e) + 1))],
    ['removed expiration', replaceField(sealed, 5, () => '')],
    ['changed integrity salt', replaceField(sealed, 6, flipFirstChar)],
    ['changed HMAC', replaceField(sealed, 7, flipFirstChar)],
    ['non-canonical HMAC', replaceField(sealed, 7, nonCanonicalBase64url)],
    ['truncated HMAC', replaceField(sealed, 7, (h) => h.slice(0, 40))],
    ['empty HMAC', replaceField(sealed, 7, () => '')],
    ['padded HMAC', `${sealed}=`],
    ['trailing newline', `${sealed}\n`],
  ]
  for (const [label, input] of tampered) {
    it(`rejects ${label} with INTEGRITY: Bad hmac value`, async () => {
      await assertIronError(unseal(input, PASSWORD, defaults), 'INTEGRITY', 'Bad hmac value')
    })
  }

  it('rejects wrong password with INTEGRITY: Bad hmac value', async () => {
    await assertIronError(unseal(sealed, PASSWORD.toUpperCase(), defaults), 'INTEGRITY', 'Bad hmac value')
  })

  it('rejects non-empty macSalt with key buffer with INTEGRITY: Bad hmac value', async () => {
    const ticket = await seal(SAMPLE_VALUE, KEY_BUFFER, defaults)
    const salted = replaceField(ticket, 6, () => 'f1'.repeat(32))
    await assertIronError(unseal(salted, KEY_BUFFER, defaults), 'INTEGRITY', 'Bad hmac value')
    assert.deepEqual(await unseal(ticket, KEY_BUFFER, defaults), SAMPLE_VALUE)
  })

  it('verifies HMAC before checking expiration', async () => {
    const later = makeOptions({ localtimeOffsetMsec: 2 * HOUR })
    await assertIronError(
      unseal(replaceField(sealed, 4, flipFirstChar), PASSWORD, later),
      'INTEGRITY',
      'Bad hmac value',
    )
    await assertIronError(unseal(sealed, PASSWORD, later), 'EXPIRED', 'Expired seal')
  })

  it('invokes decode only after HMAC and expiration checks succeed', async () => {
    const decoded: string[] = []
    const decode = (text: string) => {
      decoded.push(text)
      return JSON.parse(text)
    }
    const later = makeOptions({ localtimeOffsetMsec: 2 * HOUR, decode })
    await assert.rejects(() => unseal(replaceField(sealed, 4, flipFirstChar), PASSWORD, later), IronError)
    await assert.rejects(() => unseal(sealed, PASSWORD, later), IronError)
    assert.deepEqual(decoded, [])
    assert.deepEqual(await unseal(sealed, PASSWORD, makeOptions({ decode })), SAMPLE_VALUE)
    assert.deepEqual(decoded, [JSON.stringify(SAMPLE_VALUE)])
  })

  for (const [label, secret] of [
    ['string password', PASSWORD],
    ['key buffer', KEY_BUFFER],
  ] as const) {
    it(`rejects every single-character edit, deletion, and insertion for ${label}`, async () => {
      const genuine = await seal(SAMPLE_VALUE, secret, defaults)
      for (let i = 0; i <= genuine.length; i++) {
        const [head, tail] = [genuine.slice(0, i), genuine.slice(i + 1)]
        const candidates = 'AB09f-_*=. \n'.split('').map((ch) => head + ch + tail)
        if (i < genuine.length) candidates.push(head + nonCanonicalBase64url(genuine[i]!) + tail)
        candidates.push(head + tail, `${head}A${genuine.slice(i)}`, `${head}*${genuine.slice(i)}`)
        for (const candidate of candidates) {
          if (candidate === genuine) continue
          const error = await rejectsWith(() => unseal(candidate, secret, defaults), IronError, candidate)
          assert.ok(['MALFORMED', 'INTEGRITY'].includes(error.code), `unexpected code ${error.code} for ${candidate}`)
        }
      }
      assert.deepEqual(await unseal(genuine, secret, defaults), SAMPLE_VALUE)
    })
  }

  it('rejects non-JSON payload with DECODE without leaking content', async () => {
    const nonJson = await seal(SAMPLE_VALUE, PASSWORD, makeOptions({ encode: () => 'secret payload' }))
    const error = await assertIronError(
      unseal(nonJson, PASSWORD, defaults),
      'DECODE',
      'Failed parsing sealed object JSON',
    )
    assert.deepEqual((error.cause as Error).message, 'Payload is not valid JSON')
  })

  it('rejects invalid UTF-8 payload with DECODE', async () => {
    // Sealed externally with PASSWORD and defaults; raw plaintext bytes: 22 61 ff 62 22 (invalid UTF-8).
    const invalidUtf8 = [
      'Fe26.2',
      '',
      'e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0',
      'wMHCw8TFxsfIycrLzM3Ozw',
      'tJWNgcIgjOmdvWHzcxAHwQ',
      '',
      'f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1',
      '1JIqa4Q28XQgZlceYswbTHvo8WaXatz9FBYVuXiS1HU',
    ].join('*')
    await assertIronError(
      unseal(invalidUtf8, PASSWORD, makeOptions({ decode: (t) => t })),
      'DECODE',
      'Failed parsing sealed object JSON',
    )
  })

  for (const [label, thrown] of [
    ['Error', new Error('decode failure')],
    ['null', null],
    ['string', 'text'],
  ] as const) {
    it(`preserves ${label} thrown or rejected by decode as cause`, async () => {
      const throwing = () => {
        throw thrown
      }
      for (const decode of [throwing, () => Promise.reject(thrown)]) {
        const error = await assertIronError(
          unseal(sealed, PASSWORD, makeOptions({ decode })),
          'DECODE',
          'Failed parsing sealed object JSON',
        )
        assert.equal(error.cause, thrown)
      }
    })
  }

  it('accepts cross-realm Uint8Array passwords and plain JSON payloads', async () => {
    const rawKey = runInNewContext('new Uint8Array(32).fill(7)')
    const payload = runInNewContext('({ id: 7, roles: ["admin"] })')
    const ticket = await seal(payload, { id: 'f', secret: rawKey }, defaults)
    assert.deepEqual(await unseal(ticket, { f: { secret: rawKey } }, defaults), { id: 7, roles: ['admin'] })

    const directTicket = await seal(payload, rawKey, defaults)
    assert.deepEqual(await unseal(directTicket, rawKey, defaults), { id: 7, roles: ['admin'] })

    const foreignAb = runInNewContext('new ArrayBuffer(32)')
    await assertArgError(seal(SAMPLE_VALUE, foreignAb, defaults), [TypeError, 'Empty password'])
  })

  it('accepts a Proxy with a string-only get trap as key map', async () => {
    const ticket = await seal(SAMPLE_VALUE, { id: 'k', secret: PASSWORD }, defaults)
    const proxyMap = new Proxy(
      { k: PASSWORD },
      {
        get(target, prop, receiver) {
          if (typeof prop !== 'string') throw new TypeError('string keys only')
          return Reflect.get(target, prop, receiver)
        },
      },
    )
    assert.deepEqual(await unseal(ticket, proxyMap, defaults), SAMPLE_VALUE)
  })

  it('rejects ill-formed Unicode strings from custom encode and JSON.rawJSON()', async () => {
    await assertIronError(
      seal(SAMPLE_VALUE, PASSWORD, makeOptions({ encode: () => '"a\ud800"' })),
      'ENCODE',
      'Data is not JSON serializable',
    )
    const rawJSON = (JSON as { rawJSON?: (text: string) => unknown }).rawJSON
    if (typeof rawJSON === 'function') {
      await assertIronError(
        seal({ bad: rawJSON('"a\ud800"') }, PASSWORD, defaults),
        'ENCODE',
        'Data is not JSON serializable',
      )
    }
  })
})
