import { assert, assertEquals, assertMatch, assertNotEquals, assertRejects, assertStrictEquals } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { IronError, type IronErrorCode } from 'iron-webcrypto'
import { defaults, type Password, type password, seal, type SealOptions, unseal } from 'iron-webcrypto/legacy'
import compatVectors from './fixtures/fe26.2.json' with { type: 'json' }
import {
  type ArgErrorSpec,
  assertArgError,
  assertIronError,
  flipFirstChar,
  LARGE_SIZES,
  nonCanonicalBase64url,
  PASSWORD,
  replaceField,
  reviveHex,
  SAMPLE_VALUE,
  SMALL_SIZES,
  utf8,
} from './helpers.ts'

interface CompatVector {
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

function makeOpts(changes: Partial<SealOptions> = {}, enc: object = {}, mac: object = {}): SealOptions {
  return {
    ...defaults,
    ...changes,
    encryption: { ...defaults.encryption, ...enc },
    integrity: { ...defaults.integrity, ...mac },
  }
}

const CTR_OPTS = makeOpts({}, { algorithm: 'aes-128-ctr' })
const sealed = await seal(SAMPLE_VALUE, { id: 'k1', secret: PASSWORD }, makeOpts({ ttl: HOUR }))
const shortLived = await seal(SAMPLE_VALUE, PASSWORD, makeOpts({ ttl: 1000 }))

type RejectionCase = [
  label: string,
  kind: IronErrorCode | ArgErrorSpec[0],
  message: string,
  run: () => Promise<unknown>,
]

function testRejections(cases: RejectionCase[]): void {
  for (const [label, kind, message, run] of cases) {
    const tag = typeof kind === 'string' ? kind : kind.name
    it(`rejects ${label} with ${tag}: ${message}`, async () => {
      if (typeof kind === 'string') await assertIronError(run(), kind, message)
      else await assertArgError(run(), [kind, message])
    })
  }
}

function toBase64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

async function forgeSigned(mutate: (fields: string[]) => void = () => {}): Promise<string> {
  const fields = (await seal(SAMPLE_VALUE, KEY_BUFFER, defaults)).split('*').slice(0, 6)
  mutate(fields)
  const key = await crypto.subtle.importKey('raw', KEY_BUFFER, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const hmac = await crypto.subtle.sign('HMAC', key, utf8(fields.join('*')))
  return `${fields.join('*')}**${toBase64url(new Uint8Array(hmac))}`
}

describe('Fe26.2 compatibility vectors', () => {
  for (const vec of compatVectors as CompatVector[]) {
    it(`unseals ${vec.sealedBy} vector: ${vec.name}`, async () => {
      const clock = { localtimeOffsetMsec: vec.now === undefined ? 0 : vec.now - Date.now() }
      const opts = makeOpts(clock, vec.options?.encryption, vec.options?.integrity)
      assertEquals(await unseal(vec.ticket, reviveHex(vec.password), opts), vec.value)
    })
  }
})

describe('defaults', () => {
  it('freezes top-level and nested encryption/integrity configs', () => {
    assertEquals([defaults, defaults.encryption, defaults.integrity].map(Object.isFrozen), [true, true, true])
  })
})

describe('seal', () => {
  it('produces valid Fe26.2 tickets for text passwords, key buffers, and named IDs', async () => {
    assertMatch(
      await seal(SAMPLE_VALUE, PASSWORD, defaults),
      /^Fe26\.2\*\*[0-9a-f]{64}\*[\w-]{22}\*[\w-]+\*\*[0-9a-f]{64}\*[\w-]{43}$/,
    )
    assertMatch(
      await seal(SAMPLE_VALUE, KEY_BUFFER, defaults),
      /^Fe26\.2\*\*\*[\w-]{22}\*[\w-]+\*\*\*[\w-]{43}$/,
    )
    assertMatch(sealed, /^Fe26\.2\*k1\*/)
  })

  it('draws fresh salts and IV on every call and rounds saltBits up to whole bytes', async () => {
    const [a, b] = [await seal(SAMPLE_VALUE, PASSWORD, defaults), await seal(SAMPLE_VALUE, PASSWORD, defaults)]
    for (const idx of [2, 3, 6]) assertNotEquals(a.split('*')[idx], b.split('*')[idx])

    const smallSalt = await seal(SAMPLE_VALUE, PASSWORD, makeOpts({}, { saltBits: 12 }, { saltBits: 12 }))
    assertMatch(smallSalt, /^Fe26\.2\*\*[0-9a-f]{4}\*[\w-]{22}\*[\w-]+\*\*[0-9a-f]{4}\*[\w-]{43}$/)
  })

  it('computes expiration from Date.now + localtimeOffsetMsec + ttl (including optional/fractional offset)', async () => {
    const before = Date.now()
    const t1 = await seal(SAMPLE_VALUE, PASSWORD, makeOpts({ ttl: 1000, localtimeOffsetMsec: 5000 }))
    const exp1 = Number(t1.split('*')[5])
    assert(before + 6000 <= exp1 && exp1 <= Date.now() + 6000)

    const { localtimeOffsetMsec: _, ...withoutOffset } = makeOpts({ ttl: HOUR })
    const t2 = await seal(SAMPLE_VALUE, PASSWORD, withoutOffset)
    const exp2 = Number(t2.split('*')[5])
    assert(before + HOUR <= exp2 && exp2 <= Date.now() + HOUR)
    assertEquals(await unseal(t2, PASSWORD, withoutOffset), SAMPLE_VALUE)

    const fracOpts = makeOpts({ ttl: HOUR, localtimeOffsetMsec: 0.5 })
    const t3 = await seal(SAMPLE_VALUE, PASSWORD, fracOpts)
    assertMatch(t3.split('*')[5]!, /^\d+$/)
    assertEquals(await unseal(t3, PASSWORD, fracOpts), SAMPLE_VALUE)
  })

  it('round-trips falsy values and 0B..1MiB payloads for aes-256-cbc and aes-128-ctr', async () => {
    for (const val of [0, false, null, '']) {
      assertEquals(await unseal(await seal(val, PASSWORD, defaults), PASSWORD, defaults), val)
    }

    for (const base of [defaults, CTR_OPTS]) {
      const textOpts = { ...base, encode: (v: unknown) => v as string, decode: (s: string) => s }
      for (const size of [...SMALL_SIZES, ...LARGE_SIZES]) {
        const text = 'abcdefghijklmnopqrstuvwxyz0123456789'.repeat(Math.ceil(size / 36)).slice(0, size)
        assertEquals(await unseal(await seal(text, PASSWORD, textOpts), PASSWORD, textOpts), text)
      }
    }
  })

  it('ignores password-stretching options for raw key buffers and ignores unseal-only options', async () => {
    const unused = { saltBits: 'none', iterations: null, minPasswordlength: -1 }
    const bufOpts = makeOpts({}, unused, unused)
    assertEquals(await unseal(await seal(SAMPLE_VALUE, KEY_BUFFER, bufOpts), KEY_BUFFER, bufOpts), SAMPLE_VALUE)

    const sealOnly = makeOpts({ timestampSkewSec: 'bad', decode: 5 } as unknown as SealOptions)
    assertEquals(await unseal(await seal(SAMPLE_VALUE, PASSWORD, sealOnly), PASSWORD, defaults), SAMPLE_VALUE)
  })

  const withStep = (step: object) => () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({}, step, step))
  testRejections([
    ['null options', TypeError, 'Bad options', () => seal(SAMPLE_VALUE, PASSWORD, null as unknown as SealOptions)],
    ['missing step configs', TypeError, 'Bad options', () => seal(SAMPLE_VALUE, PASSWORD, { ttl: 0 } as SealOptions)],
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
      'missing secret on object',
      TypeError,
      'Empty password',
      () => seal(SAMPLE_VALUE, { id: 'k1', secret: undefined as unknown as Password }, defaults),
    ],
    [
      'invalid password id chars',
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
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ ttl: '3600' as unknown as number })),
    ],
    ['negative ttl', RangeError, 'Bad options: ttl', () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ ttl: -1 }))],
    [
      'overflowing ttl',
      RangeError,
      'Bad options: ttl',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ ttl: Number.MAX_SAFE_INTEGER })),
    ],
    [
      'string localtimeOffsetMsec',
      TypeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ localtimeOffsetMsec: '5' as unknown as number })),
    ],
    [
      'NaN localtimeOffsetMsec',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ localtimeOffsetMsec: NaN })),
    ],
    [
      'pre-epoch localtimeOffsetMsec',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ localtimeOffsetMsec: -1e15 })),
    ],
    [
      'non-function encode',
      TypeError,
      'Bad options: encode',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ encode: 'JSON.stringify' as unknown as () => string })),
    ],
    [
      'empty integrity step',
      TypeError,
      'Unknown algorithm: undefined',
      () => seal(SAMPLE_VALUE, PASSWORD, { ...defaults, integrity: {} } as SealOptions),
    ],
    ['MAC algorithm in cipher slot', RangeError, 'Unknown algorithm: sha256', withStep({ algorithm: 'sha256' })],
    ['array algorithm', TypeError, 'Unknown algorithm: an array', withStep({ algorithm: ['aes-256-cbc'] })],
    ['null minPasswordlength', TypeError, 'Bad options: minPasswordlength', withStep({ minPasswordlength: null })],
    ['negative minPasswordlength', RangeError, 'Bad options: minPasswordlength', withStep({ minPasswordlength: -1 })],
    ['missing saltBits', TypeError, 'Missing salt and saltBits options', withStep({ saltBits: undefined })],
    ['zero saltBits', RangeError, 'Missing salt and saltBits options', withStep({ saltBits: 0 })],
    ['string saltBits', TypeError, 'Bad options: saltBits', withStep({ saltBits: '256' })],
    ['fractional saltBits', RangeError, 'Bad options: saltBits', withStep({ saltBits: 12.5 })],
    ['saltBits > 524288', RangeError, 'Bad options: saltBits', withStep({ saltBits: 524_289 })],
    ['missing iterations', TypeError, 'Bad options: iterations', withStep({ iterations: undefined })],
    ['string iterations', TypeError, 'Bad options: iterations', withStep({ iterations: '2' })],
    ['zero iterations', RangeError, 'Bad options: iterations', withStep({ iterations: 0 })],
    ['fractional iterations', RangeError, 'Bad options: iterations', withStep({ iterations: 1.5 })],
    ['iterations = 2^32', RangeError, 'Bad options: iterations', withStep({ iterations: 2 ** 32 })],
    [
      'oversized AES key buffer',
      RangeError,
      'Key buffer (password) too large',
      () => seal(SAMPLE_VALUE, KEY_BUFFER, CTR_OPTS),
    ],
    ['non-JSON value', 'ENCODE', 'Data is not JSON serializable', () => seal(new Date(0), PASSWORD, defaults)],
    [
      'async encode returning Promise',
      'ENCODE',
      'Data is not JSON serializable',
      () =>
        seal(SAMPLE_VALUE, PASSWORD, makeOpts({ encode: (() => Promise.resolve('"x"')) as unknown as () => string })),
    ],
    [
      'encode returning non-string',
      'ENCODE',
      'Data is not JSON serializable',
      () => seal(SAMPLE_VALUE, PASSWORD, makeOpts({ encode: () => 5 as unknown as string })),
    ],
  ])

  it('preserves thrown error as cause on ENCODE', async () => {
    const boom = new Error('encode failure')
    const opts = makeOpts({
      encode: () => {
        throw boom
      },
    })
    assertStrictEquals((await assertIronError(seal(SAMPLE_VALUE, PASSWORD, opts), 'ENCODE')).cause, boom)
  })
})

describe('unseal', () => {
  const mixed = { encryption: PASSWORD, integrity: KEY_BUFFER }
  const twoStrings = { encryption: PASSWORD, integrity: OTHER_PASSWORD }
  const twoBuffers = { encryption: KEY_BUFFER, integrity: OTHER_KEY_BUFFER }

  const roundTripCases: [
    label: string,
    sealPwd: password.Hash[string],
    unsealPwd: Password | password.Hash,
    opts?: SealOptions,
  ][] = [
    ['text password (CBC)', PASSWORD, PASSWORD],
    ['text password (CTR)', PASSWORD, PASSWORD, CTR_OPTS],
    ['raw key buffer', KEY_BUFFER, KEY_BUFFER],
    ['id matched in password hash', { id: 'k1', secret: PASSWORD }, { k1: PASSWORD, k0: 'x'.repeat(32) }],
    ['id unsealed with standalone password', { id: 'k1', secret: PASSWORD }, PASSWORD],
    ['unnamed ticket matched via hash default', PASSWORD, { default: PASSWORD }],
    ['id matched via hash Secret entry', { id: 'k1', secret: PASSWORD }, { k1: { secret: PASSWORD } }],
    ['mixed text encryption + raw integrity key', mixed, { default: mixed }],
    ['separate text passwords', twoStrings, { default: twoStrings }],
    ['separate raw key buffers', twoBuffers, { default: twoBuffers }],
  ]
  for (const [label, sealPwd, unsealPwd, opts = defaults] of roundTripCases) {
    it(`round-trips ${label}`, async () => {
      assertEquals(await unseal(await seal(SAMPLE_VALUE, sealPwd, opts), unsealPwd, opts), SAMPLE_VALUE)
    })
  }

  it('preserves leading BOM through custom encode/decode and ignores seal-only options', async () => {
    const custom = makeOpts({ encode: (v) => `\ufeff${v}`, decode: (s) => s })
    assertEquals(await unseal(await seal('text', PASSWORD, custom), PASSWORD, custom), '\ufefftext')

    const withBadSealOpts = makeOpts({ ttl: 'an hour', encode: 5 } as unknown as SealOptions, { saltBits: 'none' })
    assertEquals(await unseal(sealed, PASSWORD, withBadSealOpts), SAMPLE_VALUE)
  })

  it('enforces timestampSkewSec (including fractional and negative values)', async () => {
    assertEquals(await unseal(shortLived, PASSWORD, makeOpts({ localtimeOffsetMsec: 30_000 })), SAMPLE_VALUE)
    await assertIronError(
      unseal(shortLived, PASSWORD, makeOpts({ localtimeOffsetMsec: 120_000 })),
      'EXPIRED',
      'Expired seal',
    )

    assertEquals(
      await unseal(shortLived, PASSWORD, makeOpts({ localtimeOffsetMsec: 30_000, timestampSkewSec: 40.5 })),
      SAMPLE_VALUE,
    )
    await assertIronError(
      unseal(shortLived, PASSWORD, makeOpts({ localtimeOffsetMsec: 30_000, timestampSkewSec: 20.5 })),
      'EXPIRED',
      'Expired seal',
    )
    await assertIronError(unseal(sealed, PASSWORD, makeOpts({ timestampSkewSec: -3600 })), 'EXPIRED', 'Expired seal')
  })

  // Regression ticket sealed by iron-webcrypto 2.0.0 with aes-128-ctr and a 32-byte key buffer (which ran AES-256).
  const oversizedAes128Ticket = [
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
      () => unseal(replaceField(sealed, 5, () => 'abc'), PASSWORD, defaults),
    ],
    [
      'leading-zero expiration',
      'MALFORMED',
      'Invalid expiration',
      () => unseal(replaceField(sealed, 5, (e) => `0${e}`), PASSWORD, defaults),
    ],
    ['unknown key id', 'UNRECOGNIZED', 'Cannot find password: k1', () => unseal(sealed, { k2: PASSWORD }, defaults)],
    [
      'inherited prototype key id',
      'UNRECOGNIZED',
      'Cannot find password: constructor',
      () => unseal(replaceField(sealed, 1, () => 'constructor'), { k1: PASSWORD }, defaults),
    ],
    [
      'missing default entry',
      'UNRECOGNIZED',
      'Cannot find password: default',
      () => unseal(shortLived, { k1: PASSWORD }, defaults),
    ],
    [
      'undefined password',
      TypeError,
      'Empty password',
      () => unseal(sealed, undefined as unknown as Password, defaults),
    ],
    ['empty password', RangeError, 'Empty password', () => unseal(sealed, '', defaults)],
    [
      'short text password',
      RangeError,
      'Password string too short (min 32 characters required)',
      () => unseal(sealed, 'short', defaults),
    ],
    [
      'undersized key buffer',
      RangeError,
      'Key buffer (password) too small',
      () => unseal(sealed, new Uint8Array(31), defaults),
    ],
    ['missing step configs', TypeError, 'Bad options', () => unseal(sealed, PASSWORD, { ttl: 0 } as SealOptions)],
    [
      'unknown MAC algorithm',
      RangeError,
      'Unknown algorithm: sha512',
      () => unseal(sealed, PASSWORD, makeOpts({}, {}, { algorithm: 'sha512' })),
    ],
    [
      'zero encryption iterations',
      RangeError,
      'Bad options: iterations',
      () => unseal(sealed, PASSWORD, makeOpts({}, { iterations: 0 })),
    ],
    [
      'undefined timestampSkewSec',
      TypeError,
      'Bad options: timestampSkewSec',
      () => unseal(sealed, PASSWORD, makeOpts({ timestampSkewSec: undefined as unknown as number })),
    ],
    [
      'infinite timestampSkewSec',
      RangeError,
      'Bad options: timestampSkewSec',
      () => unseal(sealed, PASSWORD, makeOpts({ timestampSkewSec: Infinity })),
    ],
    [
      'null localtimeOffsetMsec',
      TypeError,
      'Bad options: localtimeOffsetMsec',
      () => unseal(sealed, PASSWORD, makeOpts({ localtimeOffsetMsec: null as unknown as number })),
    ],
    [
      'infinite localtimeOffsetMsec',
      RangeError,
      'Bad options: localtimeOffsetMsec',
      () => unseal(sealed, PASSWORD, makeOpts({ localtimeOffsetMsec: -Infinity })),
    ],
    [
      'non-function decode',
      TypeError,
      'Bad options: decode',
      () => unseal(sealed, PASSWORD, makeOpts({ decode: 'JSON.parse' as unknown as () => unknown })),
    ],
    [
      'oversized 32B key with aes-128-ctr',
      RangeError,
      'Key buffer (password) too large',
      () => unseal(oversizedAes128Ticket, Uint8Array.from({ length: 32 }, (_, i) => i), CTR_OPTS),
    ],
  ])

  it('rejects non-string tickets with MALFORMED', async () => {
    for (const bad of [undefined, null, 42, [sealed], new String(sealed)]) {
      await assertIronError(
        unseal(bad as string, PASSWORD, defaults),
        'MALFORMED',
        'Incorrect number of sealed components',
      )
    }
  })

  const badCiphertexts: [label: string, mutate: (f: string[]) => void][] = [
    ['non-base64url IV', (f) => (f[3] = 'not-base64url!')],
    ['8-byte IV', (f) => (f[3] = 'AAAAAAAAAAA')],
    ['truncated CBC ciphertext', (f) => (f[4] = f[4]!.slice(0, -4))],
    ['non-base64url ciphertext', (f) => (f[4] = `${f[4]!.slice(0, -1)}!`)],
  ]
  for (const [label, mutate] of badCiphertexts) {
    it(`rejects validly signed ticket with ${label} as INTEGRITY: Bad encrypted value`, async () => {
      const err = await assertIronError(
        unseal(await forgeSigned(mutate), KEY_BUFFER, defaults),
        'INTEGRITY',
        'Bad encrypted value',
      )
      assertStrictEquals(err.cause, undefined)
      assertEquals(await unseal(await forgeSigned(), KEY_BUFFER, defaults), SAMPLE_VALUE)
    })
  }

  const tamperedCases: [label: string, input: string][] = [
    ['altered id', replaceField(sealed, 1, () => 'k2')],
    ['altered encryption salt', replaceField(sealed, 2, flipFirstChar)],
    ['altered IV', replaceField(sealed, 3, flipFirstChar)],
    ['altered ciphertext', replaceField(sealed, 4, flipFirstChar)],
    ['incremented expiration', replaceField(sealed, 5, (e) => String(Number(e) + 1))],
    ['removed expiration', replaceField(sealed, 5, () => '')],
    ['altered integrity salt', replaceField(sealed, 6, flipFirstChar)],
    ['altered HMAC', replaceField(sealed, 7, flipFirstChar)],
    ['non-canonical HMAC spelling', replaceField(sealed, 7, nonCanonicalBase64url)],
    ['truncated HMAC', replaceField(sealed, 7, (h) => h.slice(0, 40))],
    ['empty HMAC', replaceField(sealed, 7, () => '')],
    ['padded HMAC', `${sealed}=`],
    ['trailing newline', `${sealed}\n`],
  ]
  for (const [label, input] of tamperedCases) {
    it(`rejects ${label} with INTEGRITY: Bad hmac value`, async () => {
      await assertIronError(unseal(input, PASSWORD, defaults), 'INTEGRITY', 'Bad hmac value')
    })
  }

  it('rejects wrong password, unexpected integrity salt on key buffer, and tampered expired tickets as INTEGRITY', async () => {
    await assertIronError(unseal(sealed, PASSWORD.toUpperCase(), defaults), 'INTEGRITY', 'Bad hmac value')

    const fields = (await seal(SAMPLE_VALUE, KEY_BUFFER, defaults)).split('*')
    for (const salt of ['x', 'f1'.repeat(32)]) {
      const salted = fields.map((f, i) => (i === 6 ? salt : f)).join('*')
      await assertIronError(unseal(salted, KEY_BUFFER, defaults), 'INTEGRITY', 'Bad hmac value')
    }
    assertEquals(await unseal(fields.join('*'), KEY_BUFFER, defaults), SAMPLE_VALUE)

    const later = makeOpts({ localtimeOffsetMsec: 2 * HOUR })
    await assertIronError(
      unseal(replaceField(sealed, 4, flipFirstChar), PASSWORD, later),
      'INTEGRITY',
      'Bad hmac value',
    )
    await assertIronError(unseal(sealed, PASSWORD, later), 'EXPIRED', 'Expired seal')
  })

  for (const [label, secret] of [['text password', PASSWORD], ['key buffer', KEY_BUFFER]] as const) {
    it(`rejects any single-character edit, deletion, or insertion (${label})`, async () => {
      const genuine = await seal(SAMPLE_VALUE, secret, defaults)
      for (let i = 0; i <= genuine.length; i++) {
        const [head, tail] = [genuine.slice(0, i), genuine.slice(i + 1)]
        const candidates = [...'AB09f-_*=. \n'].map((ch) => head + ch + tail)
        if (i < genuine.length) candidates.push(head + nonCanonicalBase64url(genuine[i]!) + tail)
        candidates.push(head + tail, `${head}A${genuine.slice(i)}`, `${head}*${genuine.slice(i)}`)
        for (const mutated of candidates) {
          if (mutated === genuine) continue
          const err = await assertRejects(() => unseal(mutated, secret, defaults), IronError, undefined, mutated)
          assert(['MALFORMED', 'INTEGRITY'].includes(err.code), `unexpected ${err.code} for ${mutated}`)
        }
      }
      assertEquals(await unseal(genuine, secret, defaults), SAMPLE_VALUE)
    })
  }

  it('rejects invalid JSON and invalid UTF-8 payloads with DECODE without leaking payload text', async () => {
    const nonJson = await seal(SAMPLE_VALUE, PASSWORD, makeOpts({ encode: () => 'secret-payload' }))
    const err = await assertIronError(
      unseal(nonJson, PASSWORD, defaults),
      'DECODE',
      'Failed parsing sealed object JSON',
    )
    assertEquals((err.cause as Error).message, 'The payload is not JSON')

    // Validly sealed with PASSWORD and defaults; decrypted payload is invalid UTF-8: [0x22, 0x61, 0xff, 0x62, 0x22].
    const badUtf8Ticket = [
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
      unseal(badUtf8Ticket, PASSWORD, makeOpts({ decode: (s) => s })),
      'DECODE',
      'Failed parsing sealed object JSON',
    )
  })

  it('preserves any thrown or rejected value from custom decode as cause on DECODE', async () => {
    for (const thrown of [new Error('decode error'), null, 'text', { reason: 'obj' }]) {
      const syncFail = makeOpts({
        decode: () => {
          throw thrown
        },
      })
      const asyncFail = makeOpts({ decode: () => Promise.reject(thrown) })
      for (const opts of [syncFail, asyncFail]) {
        const err = await assertIronError(unseal(sealed, PASSWORD, opts), 'DECODE', 'Failed parsing sealed object JSON')
        assertStrictEquals(err.cause, thrown)
      }
    }
  })
})
