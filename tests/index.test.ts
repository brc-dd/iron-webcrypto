import { assert, assertEquals, assertInstanceOf, assertMatch, assertNotEquals, assertRejects } from '@std/assert'
import { describe, it } from 'cross-bdd'
import {
  createSealer,
  IronError,
  type IronErrorCode,
  type Key,
  type Sealer,
  type SealerOptions,
  type SealOptions,
  type UnsealOptions,
} from 'iron-webcrypto'
import {
  type ArgErrorSpec,
  ARGON2,
  assertArgError,
  assertIronError,
  flipFirstChar,
  KEY,
  nonCanonicalBase64url,
  NOW,
  replaceField,
  SAMPLE_VALUE,
} from './helpers.ts'

const K1: Key = { id: 'k1', ...KEY }
const K2: Key = { id: 'k2', secret: 'another secret, for the second key', kdf: 'hkdf-sha256' }

const sealer = await createSealer(K1, { algorithm: 'aes-256-gcm', ttl: 1000, now: () => NOW })
const ticket = await sealer.seal(SAMPLE_VALUE)

const rotated = await createSealer([K2, K1], { algorithm: ['aes-256-cbc+hmac-sha256', 'aes-256-gcm'], now: () => NOW })
const rotatedTicket = await rotated.seal(SAMPLE_VALUE)

const lateSealer = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => NOW * 2 })

const REJECTION_CODES: IronErrorCode[] = ['MALFORMED', 'UNRECOGNIZED', 'INTEGRITY']

describe('createSealer', () => {
  const ALG_MSG = 'algorithm must be the name of an algorithm'
  const AAD_MSG = 'aad must be a string, a Uint8Array, or a list of them'
  const invalidOptions: [label: string, options: object, ...ArgErrorSpec][] = [
    ['missing algorithm', { algorithm: undefined }, TypeError, `${ALG_MSG}, not undefined`],
    ['empty algorithm list', { algorithm: [] }, RangeError, 'algorithm must not be an empty list'],
    ['unknown algorithm', { algorithm: 'aes-256-gmc' }, RangeError, `${ALG_MSG}, not "aes-256-gmc"`],
    ['unknown algorithm in list', { algorithm: ['aes-256-gcm', 'nope'] }, RangeError, `${ALG_MSG}, not "nope"`],
    [
      'sparse algorithm list hole',
      { algorithm: ['aes-256-gcm', , 'aes-128-gcm'] },
      TypeError,
      `${ALG_MSG}, not undefined`,
    ],
    ['numeric algorithm', { algorithm: 256 }, TypeError, `${ALG_MSG}, not 256`],
    ['unauthenticated cipher alone', { algorithm: 'aes-256-cbc' }, RangeError, `${ALG_MSG}, not "aes-256-cbc"`],
    [
      'AEAD with MAC suffix',
      { algorithm: 'aes-256-gcm+hmac-sha256' },
      RangeError,
      `${ALG_MSG}, not "aes-256-gcm+hmac-sha256"`,
    ],
    [
      'AEAD with unknown suffix',
      { algorithm: 'aes-256-gcm+commit' },
      RangeError,
      `${ALG_MSG}, not "aes-256-gcm+commit"`,
    ],
    ['header code instead of algorithm name', { algorithm: 'A256GCM' }, RangeError, `${ALG_MSG}, not "A256GCM"`],
    ['uppercase algorithm name', { algorithm: 'AES-256-GCM' }, RangeError, `${ALG_MSG}, not "AES-256-GCM"`],
    ['negative ttl', { ttl: -1 }, RangeError, 'ttl must be a non-negative integer, not -1'],
    ['fractional ttl', { ttl: 1.5 }, RangeError, 'ttl must be a non-negative integer, not 1.5'],
    ['string ttl', { ttl: '3600' }, TypeError, 'ttl must be a non-negative integer, not "3600"'],
    ['null ttl', { ttl: null }, TypeError, 'ttl must be a non-negative integer, not null'],
    [
      'NaN clockTolerance',
      { clockTolerance: NaN },
      RangeError,
      'clockTolerance must be a non-negative integer, not NaN',
    ],
    ['negative maxLength', { maxLength: -1 }, RangeError, 'maxLength must be a non-negative integer, not -1'],
    ['fractional maxLength', { maxLength: 4096.5 }, RangeError, 'maxLength must be a non-negative integer, not 4096.5'],
    ['numeric aad', { aad: 5 }, TypeError, AAD_MSG],
    ['lone surrogate aad', { aad: 'user-\ud83d' }, RangeError, 'aad must be well-formed Unicode'],
    ['sparse aad list hole', { aad: ['a', , 'b'] }, TypeError, AAD_MSG],
    [
      'codec missing decode',
      { codec: { encode: () => new Uint8Array(1) } },
      TypeError,
      'codec must have an encode and a decode function',
    ],
    ['null codec', { codec: null }, TypeError, 'codec must have an encode and a decode function'],
    ['non-function clock', { now: 5 }, TypeError, 'now must be a function'],
  ]
  for (const [label, opts, kind, msg] of invalidOptions) {
    it(`rejects ${label} with ${kind.name}`, async () => {
      await assertArgError(createSealer(KEY, { algorithm: 'aes-256-gcm', ...opts } as SealerOptions), [kind, msg])
    })
  }

  it('rejects non-object options with TypeError', async () => {
    for (const bad of [undefined, null, 'aes-256-gcm']) {
      await assertArgError(createSealer(KEY, bad as unknown as SealerOptions), [TypeError, 'options must be an object'])
    }
  })

  it('ignores unknown extra properties and treats undefined options as omitted', async () => {
    const withExtras = await createSealer({ ...K1, label: 'main' } as Key, {
      algorithm: 'aes-256-gcm',
      now: () => NOW,
      purpose: 'session',
    } as SealerOptions)
    assertEquals(await withExtras.unseal(ticket, { tenant: 'acme' } as UnsealOptions), SAMPLE_VALUE)

    const withUndefined = await createSealer({ ...KEY, id: undefined }, {
      algorithm: 'aes-256-gcm',
      ttl: undefined,
      aad: undefined,
      clockTolerance: undefined,
      maxLength: undefined,
      codec: undefined,
      now: undefined,
    })
    const plain = await withUndefined.seal(SAMPLE_VALUE, { ttl: undefined, aad: undefined })
    assertMatch(plain, /^Fe26\.3\*\*A256GCM\*\*/)
    assertEquals(await withUndefined.unseal(plain, { aad: undefined }), SAMPLE_VALUE)
  })

  it('allows duplicate algorithms and snapshots caller inputs against later mutation', async () => {
    const dup = await createSealer(K1, { algorithm: ['aes-256-gcm', 'aes-256-gcm'], now: () => NOW })
    assertEquals(await dup.unseal(ticket), SAMPLE_VALUE)

    const secret = new Uint8Array(32).fill(1)
    const key = { id: 'k1', secret, kdf: 'hkdf-sha256' as const }
    const aad = ['tenant']
    const options: SealerOptions = { algorithm: 'aes-256-gcm', ttl: 1000, aad, now: () => NOW }
    const s = await createSealer(key, options)
    const before = await s.seal(SAMPLE_VALUE)

    secret.fill(2)
    key.id = 'k9'
    aad[0] = 'other'
    options.ttl = 5000
    options.now = () => NOW * 2

    const after = await s.seal(SAMPLE_VALUE)
    assertEquals(after.split('*').slice(0, 4), before.split('*').slice(0, 4))
    assertEquals(await s.unseal(before), SAMPLE_VALUE)
    assertEquals(await s.unseal(after), SAMPLE_VALUE)
  })
})

describe('seal', () => {
  it('formats ticket header with primary key id, algorithm code, expiration, fresh nonce, and body', async () => {
    assertMatch(ticket, /^Fe26\.3\*k1\*A256GCM\*1800000001000\*[\w-]{32}\*[\w-]+$/)
    assertMatch(rotatedTicket, /^Fe26\.3\*k2\*A256CBC\.HS256\*\*[\w-]{32}\*[\w-]+$/)
    assertNotEquals((await sealer.seal(SAMPLE_VALUE)).split('*')[4], ticket.split('*')[4])
  })

  it('supports per-call ttl override, ttl=0, default Date.now clock, and MAX_SAFE_INTEGER expiration', async () => {
    assertEquals((await sealer.seal(SAMPLE_VALUE, { ttl: 5000 })).split('*')[3], '1800000005000')
    assertEquals((await sealer.seal(SAMPLE_VALUE, { ttl: 0 })).split('*')[3], '')

    const timed = await createSealer(KEY, { algorithm: 'aes-256-gcm', ttl: 60_000 })
    const before = Date.now()
    const exp = Number((await timed.seal(SAMPLE_VALUE)).split('*')[3])
    assert(before + 60_000 <= exp && exp <= Date.now() + 60_000)

    const max = Number.MAX_SAFE_INTEGER
    const atEdge = await createSealer(KEY, { algorithm: 'aes-256-gcm', ttl: 1000, now: () => max - 1000 })
    const maxTicket = await atEdge.seal(SAMPLE_VALUE)
    assertEquals(maxTicket.split('*')[3], String(max))
    assertEquals(await atEdge.unseal(maxTicket), SAMPLE_VALUE)
  })

  it('enforces maxLength inclusively and rejects longer tickets with ENCODE', async () => {
    const base = { algorithm: 'aes-256-gcm', ttl: 1000, now: () => NOW } as const
    const exact = await createSealer(K1, { ...base, maxLength: ticket.length })
    assertEquals((await exact.seal(SAMPLE_VALUE)).length, ticket.length)

    const tight = await createSealer(K1, { ...base, maxLength: ticket.length - 1 })
    await assertIronError(tight.seal(SAMPLE_VALUE), 'ENCODE')
  })

  const invalidCallOpts: [label: string, options: unknown, ...ArgErrorSpec][] = [
    ['negative ttl', { ttl: -1 }, RangeError, 'ttl must be a non-negative integer, not -1'],
    ['null ttl', { ttl: null }, TypeError, 'ttl must be a non-negative integer, not null'],
    [
      'expiration overflowing 2^53',
      { ttl: Number.MAX_SAFE_INTEGER },
      RangeError,
      'The expiration must be below 2^53 milliseconds',
    ],
    ['invalid aad type', { aad: 5 }, TypeError, 'aad must be a string, a Uint8Array, or a list of them'],
    ['string passed as options', 'user-42', TypeError, 'options must be an object'],
    ['array passed as options', ['tenant', 'user-42'], TypeError, 'options must be an object'],
    ['Uint8Array passed as options', new Uint8Array([1, 2]), TypeError, 'options must be an object'],
    ['null options', null, TypeError, 'options must be an object'],
  ]
  for (const [label, opts, kind, msg] of invalidCallOpts) {
    it(`rejects ${label} with ${kind.name}`, async () => {
      await assertArgError(sealer.seal(SAMPLE_VALUE, opts as SealOptions), [kind, msg])
    })
  }
})

describe('unseal', () => {
  it('unseals tickets from primary or secondary keys and algorithms', async () => {
    assertEquals(await sealer.unseal(ticket), SAMPLE_VALUE)
    assertEquals(await rotated.unseal(ticket), SAMPLE_VALUE)
  })

  it('honors default and custom clockTolerance, and accepts non-expiring tickets indefinitely', async () => {
    let now = NOW + 1000 + 59_999
    const defaultTol = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => now })
    assertEquals(await defaultTol.unseal(ticket), SAMPLE_VALUE)
    now += 1
    await assertIronError(defaultTol.unseal(ticket), 'EXPIRED')

    now = NOW + 999
    const zeroTol = await createSealer(K1, { algorithm: 'aes-256-gcm', clockTolerance: 0, now: () => now })
    assertEquals(await zeroTol.unseal(ticket), SAMPLE_VALUE)
    now += 1
    await assertIronError(zeroTol.unseal(ticket), 'EXPIRED')

    assertEquals(await lateSealer.unseal(await sealer.seal(SAMPLE_VALUE, { ttl: 0 })), SAMPLE_VALUE)
  })

  it('enforces maxLength inclusively and rejects longer tickets with MALFORMED', async () => {
    const exact = await createSealer(K1, { algorithm: 'aes-256-gcm', maxLength: ticket.length, now: () => NOW })
    assertEquals(await exact.unseal(ticket), SAMPLE_VALUE)
    const tight = await createSealer(K1, { algorithm: 'aes-256-gcm', maxLength: ticket.length - 1, now: () => NOW })
    await assertIronError(tight.unseal(ticket), 'MALFORMED')
  })

  const malformed: [label: string, input: string][] = [
    ['empty string', ''],
    ['wrong prefix', ticket.replace('Fe26.3', 'Fe26.2')],
    ['extra field', `${ticket}*x`],
    ['trailing asterisk', `${ticket}*`],
    ['missing body field', ticket.slice(0, ticket.lastIndexOf('*'))],
    ['invalid key id char', replaceField(ticket, 1, () => 'k!')],
    ['33-char key id', replaceField(ticket, 1, () => 'k'.repeat(33))],
    ['leading-zero expiration', replaceField(ticket, 3, (e) => `0${e}`)],
    ['non-digit expiration', replaceField(ticket, 3, () => '1e3')],
    ['31-char nonce', replaceField(ticket, 4, (n) => n.slice(1))],
    ['33-char nonce', replaceField(ticket, 4, (n) => `${n}A`)],
    ['space in nonce', replaceField(ticket, 4, (n) => ` ${n.slice(1)}`)],
    ['newline in nonce', replaceField(ticket, 4, (n) => `${n}\n`)],
    ['empty body', replaceField(ticket, 5, () => '')],
    ['invalid base64url body length', replaceField(ticket, 5, (b) => b.slice(0, 5))],
    ['padded body', `${ticket}=`],
    ['space in body', replaceField(ticket, 5, (b) => `${b.slice(0, 4)} ${b.slice(4)}`)],
    ['trailing newline', `${ticket}\n`],
    ['leading space', ` ${ticket}`],
  ]
  for (const [label, input] of malformed) {
    it(`rejects ${label} with MALFORMED`, async () => {
      await assertIronError(sealer.unseal(input), 'MALFORMED')
    })
  }

  it('rejects non-string tickets and non-canonical body encodings with MALFORMED', async () => {
    for (const nonStr of [undefined, null, 42, [ticket], new String(ticket), { toString: () => ticket }]) {
      await assertIronError(sealer.unseal(nonStr as string), 'MALFORMED')
    }

    // 32B check + 4B payload ("xy") + 16B tag = 52 bytes => 70 base64url chars (has trailing unused bits).
    const short = await sealer.seal('xy')
    const body = short.split('*')[5]!
    await assertIronError(sealer.unseal(short.slice(0, -body.length) + nonCanonicalBase64url(body)), 'MALFORMED')
    assertEquals(await sealer.unseal(short), 'xy')
  })

  const unrecognized: [label: string, input: string][] = [
    ['unlisted algorithm code', replaceField(ticket, 2, () => 'C20P')],
    ['arbitrary text in algorithm field', replaceField(ticket, 2, () => 'x y')],
    ['unlisted key id', replaceField(ticket, 1, () => 'k9')],
    ['empty key id when unnamed key absent', replaceField(ticket, 1, () => '')],
  ]
  for (const [label, input] of unrecognized) {
    it(`rejects ${label} with UNRECOGNIZED`, async () => {
      await assertIronError(sealer.unseal(input), 'UNRECOGNIZED')
    })
  }

  it('rejects non-object options with TypeError', async () => {
    for (const bad of [null, 'user-42']) {
      await assertArgError(sealer.unseal(ticket, bad as UnsealOptions), [TypeError, 'options must be an object'])
    }
  })

  const tampered: [label: string, input: string][] = [
    ['flipped body start', replaceField(ticket, 5, flipFirstChar)],
    ['body swapped from another ticket', replaceField(ticket, 5, () => rotatedTicket.split('*')[5]!)],
    ['truncated body', replaceField(ticket, 5, (b) => b.slice(0, 40))],
    ['flipped nonce', replaceField(ticket, 4, flipFirstChar)],
    ['incremented expiration', replaceField(ticket, 3, () => '1800000001001')],
    ['removed expiration', replaceField(ticket, 3, () => '')],
    ['swapped to another listed algorithm', replaceField(ticket, 2, () => 'A256CBC.HS256')],
    ['swapped to another listed key id', replaceField(ticket, 1, () => 'k2')],
  ]
  for (const [label, input] of tampered) {
    it(`rejects ${label} with INTEGRITY`, async () => {
      await assertIronError(rotated.unseal(input), 'INTEGRITY')
    })
  }

  it('prioritizes INTEGRITY over EXPIRED for tampered expired tickets', async () => {
    await assertIronError(lateSealer.unseal(replaceField(ticket, 5, flipFirstChar)), 'INTEGRITY')
    await assertIronError(lateSealer.unseal(ticket), 'EXPIRED')
  })
})

describe('tampering resistance', () => {
  async function assertRejected(s: Sealer, text: string): Promise<void> {
    const err = await assertRejects(() => s.unseal(text), IronError, undefined, text)
    assert(REJECTION_CODES.includes(err.code), `unexpected code ${err.code} for ${text}`)
  }

  for (const algorithm of ['aes-256-gcm', 'aes-256-ctr+hmac-sha256', 'aes-256-cbc+hmac-sha256'] as const) {
    it(`rejects any single-character edit, deletion, or insertion in an ${algorithm} ticket`, async () => {
      const s = await createSealer(K1, { algorithm, ttl: 1000, now: () => NOW })
      const genuine = await s.seal(SAMPLE_VALUE)
      const bodyStart = genuine.lastIndexOf('*') + 1

      for (let i = 0; i <= genuine.length; i++) {
        const [head, tail] = [genuine.slice(0, i), genuine.slice(i + 1)]
        const candidates = [...'AB09z-_*=. \n'].map((ch) => head + ch + tail)
        if (i >= bodyStart && i < genuine.length) candidates.push(head + nonCanonicalBase64url(genuine[i]!) + tail)
        candidates.push(head + tail, `${head}A${genuine.slice(i)}`, `${head}*${genuine.slice(i)}`)
        for (const mutated of candidates) {
          if (mutated !== genuine) await assertRejected(s, mutated)
        }
      }
      assertEquals(await s.unseal(genuine), SAMPLE_VALUE)
    })
  }

  it('rejects emptied, doubled, reversed, case-flipped, or swapped fields', async () => {
    const fields = ticket.split('*')
    const otherFields = rotatedTicket.split('*')
    for (const [i, field] of fields.entries()) {
      const variants = [
        '',
        field + field,
        [...field].reverse().join(''),
        field.toUpperCase(),
        field.toLowerCase(),
        otherFields[i]!,
        ...fields.filter((_, j) => j !== i),
      ]
      for (const variant of variants) {
        const mutated = fields.map((f, j) => (j === i ? variant : f)).join('*')
        if (mutated !== ticket) await assertRejected(sealer, mutated)
      }
    }
  })

  it('rejects all 30 cross-ticket field splices with INTEGRITY', async () => {
    const a = ticket.split('*')
    const b = rotatedTicket.split('*')
    for (let mask = 1; mask < 31; mask++) {
      const spliced = a.map((field, i) => (i > 0 && (mask & (1 << (i - 1))) ? b[i]! : field)).join('*')
      await assertIronError(rotated.unseal(spliced), 'INTEGRITY')
    }
    assertEquals(await rotated.unseal(ticket), SAMPLE_VALUE)
    assertEquals(await rotated.unseal(rotatedTicket), SAMPLE_VALUE)
  })
})

describe('needsReseal', () => {
  const cases: [label: string, input: unknown, expected: boolean][] = [
    ['primary key and primary algorithm', rotatedTicket, false],
    ['secondary key and secondary algorithm', ticket, true],
    ['primary key and secondary algorithm', rotatedTicket.replace('A256CBC.HS256', 'A256GCM'), true],
    ['secondary key and primary algorithm', rotatedTicket.replace('*k2*', '*k1*'), true],
    ['legacy Fe26.2 ticket', 'Fe26.2**salt*iv*ciphertext**salt*hmac', true],
    ['undefined', undefined, true],
    ['null', null, true],
    ['number', 42, true],
    ['array', [rotatedTicket], true],
    ['String object', new String(rotatedTicket), true],
  ]
  for (const [label, input, expected] of cases) {
    it(`returns ${expected} for ${label}`, () => {
      assertEquals(rotated.needsReseal(input as string), expected)
    })
  }

  it('matches empty id when primary key is unnamed', async () => {
    const unnamed = await createSealer([KEY, K1], { algorithm: 'aes-256-gcm', now: () => NOW })
    assertEquals(unnamed.needsReseal(await unnamed.seal(SAMPLE_VALUE)), false)
    assertEquals(unnamed.needsReseal(ticket), true)
  })
})

describe('aad', () => {
  const cases: [label: string, aad: SealOptions['aad'], ok: boolean][] = [
    ['matching string parts', ['a', 'bc'], true],
    ['matching byte parts', [new Uint8Array([0x61]), new Uint8Array([0x62, 0x63])], true],
    ['omitted aad', undefined, false],
    ['different split boundary', ['ab', 'c'], false],
    ['concatenated single string', 'abc', false],
    ['extra empty trailing part', ['a', 'bc', ''], false],
    ['reordered parts', ['bc', 'a'], false],
  ]
  for (const [label, aad, ok] of cases) {
    it(`${ok ? 'accepts' : 'rejects'} ${label} against ['a', 'bc']`, async () => {
      const bound = await sealer.seal(SAMPLE_VALUE, { aad: ['a', 'bc'] })
      if (ok) assertEquals(await sealer.unseal(bound, { aad }), SAMPLE_VALUE)
      else await assertIronError(sealer.unseal(bound, { aad }), 'INTEGRITY')
    })
  }

  it('appends per-call aad after sealer-wide aad and treats [] as empty', async () => {
    const scoped = await createSealer(K1, { algorithm: 'aes-256-gcm', aad: 'session' })
    const plain = await createSealer(K1, { algorithm: 'aes-256-gcm' })
    const bound = await scoped.seal(SAMPLE_VALUE, { aad: 'user-42' })

    assertEquals(await scoped.unseal(bound, { aad: 'user-42' }), SAMPLE_VALUE)
    assertEquals(await plain.unseal(bound, { aad: ['session', 'user-42'] }), SAMPLE_VALUE)
    await assertIronError(scoped.unseal(bound), 'INTEGRITY')
    await assertIronError(scoped.unseal(bound, { aad: 'user-43' }), 'INTEGRITY')
    await assertIronError(plain.unseal(bound, { aad: 'user-42' }), 'INTEGRITY')
    await assertIronError(plain.unseal(bound, { aad: ['user-42', 'session'] }), 'INTEGRITY')

    assertEquals(await sealer.unseal(await sealer.seal(SAMPLE_VALUE, { aad: [] })), SAMPLE_VALUE)
    assertEquals(await sealer.unseal(ticket, { aad: [] }), SAMPLE_VALUE)
    await assertArgError(sealer.unseal(ticket, { aad: 5 } as unknown as UnsealOptions), [
      TypeError,
      'aad must be a string, a Uint8Array, or a list of them',
    ])
  })
})

describe('now clock', () => {
  const MSG = 'now must return the time in milliseconds'
  const badClocks: [label: string, fn: () => unknown, ...ArgErrorSpec][] = [
    ['fractional ms', () => NOW + 0.5, RangeError, `${MSG}, not 1800000000000.5`],
    ['negative number', () => -5, RangeError, `${MSG}, not -5`],
    ['NaN', () => NaN, RangeError, `${MSG}, not NaN`],
    ['null', () => null, TypeError, `${MSG}, not null`],
    ['string', () => String(NOW), TypeError, `${MSG}, not "1800000000000"`],
    ['Date object', () => new Date(NOW), TypeError, `${MSG}, not an object`],
    ['undefined', () => undefined, TypeError, `${MSG}, not undefined`],
  ]
  for (const [label, fn, kind, msg] of badClocks) {
    it(`rejects clock returning ${label} in seal and unseal`, async () => {
      const broken = await createSealer(K1, { algorithm: 'aes-256-gcm', ttl: 1000, now: fn as () => number })
      await assertArgError(broken.seal(SAMPLE_VALUE), [kind, msg])
      await assertArgError(broken.unseal(ticket), [kind, msg])
    })
  }

  it('wraps clock exceptions as TypeError with cause, and skips clock when non-expiring', async () => {
    const thrown = new Error('clock failure')
    const throwing = await createSealer(K1, {
      algorithm: 'aes-256-gcm',
      ttl: 1000,
      now: () => {
        throw thrown
      },
    })
    for (const p of [throwing.seal(SAMPLE_VALUE), throwing.unseal(ticket)]) {
      assertEquals((await assertArgError(p, [TypeError, MSG])).cause, thrown)
    }

    const unused = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => NaN })
    assertEquals(await unused.unseal(await unused.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
})

const badDecode = await createSealer(K1, {
  algorithm: 'aes-256-gcm',
  codec: { encode: () => new Uint8Array(1), decode: () => JSON.parse('invalid') },
})

describe('IronError codes', () => {
  const scenarios: Record<IronErrorCode, () => Promise<unknown>> = {
    MALFORMED: () => sealer.unseal('not a ticket'),
    INTEGRITY: async () => {
      const other = await createSealer({ ...K2, id: 'k1' }, { algorithm: 'aes-256-gcm', now: () => NOW })
      return await other.unseal(ticket)
    },
    EXPIRED: () => lateSealer.unseal(ticket),
    UNRECOGNIZED: () => sealer.unseal(replaceField(ticket, 1, () => 'k9')),
    DECODE: async () => await badDecode.unseal(await badDecode.seal(SAMPLE_VALUE)),
    ENCODE: () => sealer.seal(undefined),
    UNSUPPORTED: () => createSealer({ ...KEY, kdf: { ...ARGON2, memory: 1 } }, { algorithm: 'aes-256-gcm' }),
  }

  for (const [code, run] of Object.entries(scenarios) as [IronErrorCode, () => Promise<unknown>][]) {
    it(`produces IronError(${code})`, async () => {
      const err = await assertIronError(run(), code)
      assertInstanceOf(err, Error)
      assertEquals(err.name, 'IronError')
    })
  }
})
