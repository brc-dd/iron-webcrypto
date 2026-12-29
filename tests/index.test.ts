import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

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
  bytesCodec,
  flipFirstChar,
  KEY,
  nonCanonicalBase64url,
  NOW,
  OPTIONS,
  rejectsWith,
  replaceField,
  runtimeSupports,
  SAMPLE_VALUE,
} from './helpers.ts'

const K1: Key = { id: 'k1', ...KEY }
const K2: Key = { id: 'k2', secret: 'another-high-entropy-secret-for-k2!', kdf: 'hkdf-sha256' }

const sealer = await createSealer(K1, { algorithm: 'aes-256-gcm', ttl: 1000, now: () => NOW })
const ticket = await sealer.seal(SAMPLE_VALUE)

const rotated = await createSealer([K2, K1], { algorithm: ['aes-256-cbc+hmac-sha256', 'aes-256-gcm'], now: () => NOW })
const rotatedTicket = await rotated.seal(SAMPLE_VALUE)

const lateSealer = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => NOW * 2 })

const REJECTION_CODES: IronErrorCode[] = ['MALFORMED', 'UNRECOGNIZED', 'INTEGRITY']
const AAD_RULE = 'aad must be a string, Uint8Array, or array of them'

describe('createSealer', () => {
  const ALGORITHM_RULE = 'algorithm must be a supported algorithm name'
  const invalidOptions: [label: string, options: object, ...ArgErrorSpec][] = [
    ['missing algorithm', { algorithm: undefined }, TypeError, `${ALGORITHM_RULE}, got undefined`],
    ['empty algorithm list', { algorithm: [] }, RangeError, 'algorithm must not be empty'],
    ['unknown algorithm', { algorithm: 'aes-256-gmc' }, RangeError, `${ALGORITHM_RULE}, got "aes-256-gmc"`],
    ['unknown algorithm in list', { algorithm: ['aes-256-gcm', 'nope'] }, RangeError, `${ALGORITHM_RULE}, got "nope"`],
    [
      'algorithm list with hole',
      { algorithm: ['aes-256-gcm', , 'aes-128-gcm'] },
      TypeError,
      `${ALGORITHM_RULE}, got undefined`,
    ],
    ['numeric algorithm', { algorithm: 256 }, TypeError, `${ALGORITHM_RULE}, got 256`],
    ['cipher without MAC', { algorithm: 'aes-256-cbc' }, RangeError, `${ALGORITHM_RULE}, got "aes-256-cbc"`],
    [
      'cipher with unknown MAC',
      { algorithm: 'aes-256-cbc+hmac-md5' },
      RangeError,
      `${ALGORITHM_RULE}, got "aes-256-cbc+hmac-md5"`,
    ],
    [
      'cipher with removed hmac-sha1',
      { algorithm: 'aes-256-cbc+hmac-sha1' },
      RangeError,
      `${ALGORITHM_RULE}, got "aes-256-cbc+hmac-sha1"`,
    ],
    [
      'cipher with prototype MAC name',
      { algorithm: 'aes-256-cbc+toString' },
      RangeError,
      `${ALGORITHM_RULE}, got "aes-256-cbc+toString"`,
    ],
    [
      'prototype cipher with valid MAC',
      { algorithm: 'toString+hmac-sha256' },
      RangeError,
      `${ALGORITHM_RULE}, got "toString+hmac-sha256"`,
    ],
    [
      'AEAD with MAC',
      { algorithm: 'aes-256-gcm+hmac-sha256' },
      RangeError,
      `${ALGORITHM_RULE}, got "aes-256-gcm+hmac-sha256"`,
    ],
    ['wire code instead of name', { algorithm: 'A256GCM' }, RangeError, `${ALGORITHM_RULE}, got "A256GCM"`],
    ['Object.prototype method', { algorithm: 'toString' }, RangeError, `${ALGORITHM_RULE}, got "toString"`],
    ['uppercase algorithm name', { algorithm: 'AES-256-GCM' }, RangeError, `${ALGORITHM_RULE}, got "AES-256-GCM"`],
    ['negative ttl', { ttl: -1 }, RangeError, 'ttl must be a non-negative integer, got -1'],
    ['fractional ttl', { ttl: 1.5 }, RangeError, 'ttl must be a non-negative integer, got 1.5'],
    ['string ttl', { ttl: '3600' }, TypeError, 'ttl must be a non-negative integer, got "3600"'],
    ['null ttl', { ttl: null }, TypeError, 'ttl must be a non-negative integer, got null'],
    [
      'NaN clockTolerance',
      { clockTolerance: NaN },
      RangeError,
      'clockTolerance must be a non-negative integer, got NaN',
    ],
    ['negative maxLength', { maxLength: -1 }, RangeError, 'maxLength must be a non-negative integer, got -1'],
    ['fractional maxLength', { maxLength: 4096.5 }, RangeError, 'maxLength must be a non-negative integer, got 4096.5'],
    ['numeric aad', { aad: 5 }, TypeError, AAD_RULE],
    ['lone surrogate aad', { aad: 'user-\ud83d' }, RangeError, 'aad must be well-formed Unicode'],
    ['aad list with hole', { aad: ['a', , 'b'] }, TypeError, AAD_RULE],
    [
      'codec without decode',
      { codec: { encode: () => new Uint8Array(1) } },
      TypeError,
      'codec must provide encode and decode functions',
    ],
    ['null codec', { codec: null }, TypeError, 'codec must provide encode and decode functions'],
    ['numeric now', { now: 5 }, TypeError, 'now must be a function'],
  ]
  for (const [label, options, kind, message] of invalidOptions) {
    it(`rejects ${label} with ${kind.name}`, async () => {
      await assertArgError(createSealer(KEY, { ...OPTIONS, ...options }), [kind, message])
    })
  }

  it('ignores unknown properties and treats undefined options as omitted', async () => {
    const withExtras = await createSealer(
      { ...K1, label: 'main' } as Key,
      { algorithm: 'aes-256-gcm', now: () => NOW, purpose: 'session' } as SealerOptions,
    )
    assert.deepEqual(await withExtras.unseal(ticket, { tenant: 'acme' } as UnsealOptions), SAMPLE_VALUE)

    const withUndefined = await createSealer(
      { ...KEY, id: undefined },
      {
        algorithm: 'aes-256-gcm',
        ttl: undefined,
        aad: undefined,
        clockTolerance: undefined,
        maxLength: undefined,
        codec: undefined,
        now: undefined,
      },
    )
    const plain = await withUndefined.seal(SAMPLE_VALUE, { ttl: undefined, aad: undefined })
    assert.match(plain, /^Fe26\.3\*\*A256GCM\*\*/)
    assert.deepEqual(await withUndefined.unseal(plain, { aad: undefined }), SAMPLE_VALUE)
  })

  it('accepts duplicate algorithms in the algorithm list', async () => {
    const dup = await createSealer(K1, { algorithm: ['aes-256-gcm', 'aes-256-gcm'], now: () => NOW })
    assert.deepEqual(await dup.unseal(ticket), SAMPLE_VALUE)
  })

  it('ignores subsequent mutations to constructor arguments', async () => {
    const secret = new Uint8Array(32).fill(1)
    const key = { id: 'k1', secret, kdf: 'hkdf-sha256' as const }
    const aad = ['tenant']
    const options: SealerOptions = { algorithm: 'aes-256-gcm', ttl: 1000, aad, now: () => NOW }
    const created = await createSealer(key, options)
    const before = await created.seal(SAMPLE_VALUE)

    secret.fill(2)
    key.id = 'k9'
    aad[0] = 'other'
    options.ttl = 5000
    options.now = () => NOW * 2

    const after = await created.seal(SAMPLE_VALUE)
    assert.deepEqual(after.split('*').slice(0, 4), before.split('*').slice(0, 4))
    assert.deepEqual(await created.unseal(before), SAMPLE_VALUE)
    assert.deepEqual(await created.unseal(after), SAMPLE_VALUE)
  })
})

describe('sealer', () => {
  it('supports destructured methods', async () => {
    const { seal, unseal, needsReseal } = sealer
    const sealed = await seal(SAMPLE_VALUE)
    assert.deepEqual(await unseal(sealed), SAMPLE_VALUE)
    assert.deepEqual(needsReseal(sealed), false)
  })

  it('enforces the default 65,536-character maxLength', async () => {
    const raw = await createSealer(KEY, { ...OPTIONS, codec: bytesCodec })
    // Header + separator = 50 chars; body = 32 + 49,066 + 16 = 49,114 bytes -> 65,486 base64url chars (total 65,536).
    const payload = new Uint8Array(49_066)
    const maxTicket = await raw.seal(payload)
    assert.deepEqual(maxTicket.length, 65_536)
    assert.deepEqual(await raw.unseal(maxTicket), payload)
    await assertIronError(raw.seal(new Uint8Array(49_067)), 'ENCODE')
    await assertIronError(raw.unseal(`${maxTicket}A`), 'MALFORMED')
  })
})

describe('seal', () => {
  it('writes primary key id, algorithm code, expiration, fresh nonce, and body', async () => {
    assert.match(ticket, /^Fe26\.3\*k1\*A256GCM\*1800000001000\*[A-Za-z0-9_-]{32}\*[A-Za-z0-9_-]+$/)
    assert.match(rotatedTicket, /^Fe26\.3\*k2\*A256CBC\.HS256\*\*[A-Za-z0-9_-]{32}\*[A-Za-z0-9_-]+$/)
    assert.notDeepEqual((await sealer.seal(SAMPLE_VALUE)).split('*')[4], ticket.split('*')[4])
  })

  it('overrides sealer ttl with per-call ttl and disables expiration on 0', async () => {
    assert.deepEqual((await sealer.seal(SAMPLE_VALUE, { ttl: 5000 })).split('*')[3], '1800000005000')
    assert.deepEqual((await sealer.seal(SAMPLE_VALUE, { ttl: 0 })).split('*')[3], '')
  })

  it('accepts epoch 0 as current time', async () => {
    const atEpoch = await createSealer(KEY, { ...OPTIONS, ttl: 1000, now: () => 0 })
    assert.deepEqual((await atEpoch.seal(SAMPLE_VALUE)).split('*')[3], '1000')
  })

  it('defaults to Date.now when now is omitted', async () => {
    const timed = await createSealer(KEY, { algorithm: 'aes-256-gcm', ttl: 60_000 })
    const before = Date.now()
    const expiration = Number((await timed.seal(SAMPLE_VALUE)).split('*')[3])
    assert.ok(before + 60_000 <= expiration && expiration <= Date.now() + 60_000)
  })

  it('accepts the maximum safe expiration (2^53 - 1)', async () => {
    const max = Number.MAX_SAFE_INTEGER
    const edge = await createSealer(KEY, { algorithm: 'aes-256-gcm', ttl: 1000, now: () => max - 1000 })
    const edgeTicket = await edge.seal(SAMPLE_VALUE)
    assert.deepEqual(edgeTicket.split('*')[3], String(max))
    assert.deepEqual(await edge.unseal(edgeTicket), SAMPLE_VALUE)
  })

  for (const algorithm of ['aes-256-gcm', 'aes-256-ctr+hmac-sha256', 'aes-256-cbc+hmac-sha256'] as const) {
    it(`enforces exact maxLength boundary across block sizes for ${algorithm}`, async () => {
      const base = { algorithm, ttl: 1000, now: () => NOW, codec: bytesCodec } as const
      const baselineSealer = await createSealer(K1, base)
      for (const size of [0, 15, 16, 17]) {
        const payload = new Uint8Array(size).fill(size)
        const baseline = await baselineSealer.seal(payload)
        const exact = await createSealer(K1, { ...base, maxLength: baseline.length })
        assert.deepEqual((await exact.seal(payload)).length, baseline.length)

        const tight = await createSealer(K1, { ...base, maxLength: baseline.length - 1 })
        await assertIronError(tight.seal(payload), 'ENCODE')
      }
    })
  }

  const invalidOptions: [label: string, options: unknown, ...ArgErrorSpec][] = [
    ['negative ttl', { ttl: -1 }, RangeError, 'ttl must be a non-negative integer, got -1'],
    ['null ttl', { ttl: null }, TypeError, 'ttl must be a non-negative integer, got null'],
    [
      'expiration >= 2^53',
      { ttl: Number.MAX_SAFE_INTEGER },
      RangeError,
      'expiration must be less than 2^53 milliseconds',
    ],
    ['numeric aad', { aad: 5 }, TypeError, AAD_RULE],
    ['string options', 'user-42', TypeError, 'options must be an object'],
    ['array options', ['tenant', 'user-42'], TypeError, 'options must be an object'],
    ['Uint8Array options', new Uint8Array([1, 2]), TypeError, 'options must be an object'],
    ['null options', null, TypeError, 'options must be an object'],
  ]
  for (const [label, options, kind, message] of invalidOptions) {
    it(`rejects ${label} with ${kind.name}`, async () => {
      await assertArgError(sealer.seal(SAMPLE_VALUE, options as SealOptions), [kind, message])
    })
  }
})

describe('unseal', () => {
  it('unseals tickets from every configured key and algorithm', async () => {
    assert.deepEqual(await rotated.unseal(ticket), SAMPLE_VALUE)
    assert.deepEqual(await rotated.unseal(rotatedTicket), SAMPLE_VALUE)
  })

  it('rejects expired tickets with EXPIRED once clockTolerance elapses', async () => {
    let now = NOW + 1000 + 59_999
    const tolerant = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => now })
    assert.deepEqual(await tolerant.unseal(ticket), SAMPLE_VALUE)
    now += 1
    await assertIronError(tolerant.unseal(ticket), 'EXPIRED')

    now = NOW + 999
    const strict = await createSealer(K1, { algorithm: 'aes-256-gcm', clockTolerance: 0, now: () => now })
    assert.deepEqual(await strict.unseal(ticket), SAMPLE_VALUE)
    now += 1
    await assertIronError(strict.unseal(ticket), 'EXPIRED')
  })

  it('unseals non-expiring tickets regardless of current time', async () => {
    assert.deepEqual(await lateSealer.unseal(await sealer.seal(SAMPLE_VALUE, { ttl: 0 })), SAMPLE_VALUE)
  })

  it('enforces maxLength before parsing', async () => {
    const exact = await createSealer(K1, { algorithm: 'aes-256-gcm', maxLength: ticket.length, now: () => NOW })
    assert.deepEqual(await exact.unseal(ticket), SAMPLE_VALUE)
    const tight = await createSealer(K1, { algorithm: 'aes-256-gcm', maxLength: ticket.length - 1, now: () => NOW })
    await assertIronError(tight.unseal(ticket), 'MALFORMED')
    await assertIronError(tight.unseal('x'.repeat(ticket.length)), 'MALFORMED')
  })

  const malformed: [label: string, input: string][] = [
    ['empty string', ''],
    ['wrong prefix', ticket.replace('Fe26.3', 'Fe26.2')],
    ['extra field', `${ticket}*x`],
    ['trailing asterisk', `${ticket}*`],
    ['missing body field', ticket.slice(0, ticket.lastIndexOf('*'))],
    ['invalid char in key id', replaceField(ticket, 1, () => 'k!')],
    ['33-character key id', replaceField(ticket, 1, () => 'k'.repeat(33))],
    ['empty algorithm code', replaceField(ticket, 2, () => '')],
    ['whitespace in algorithm code', replaceField(ticket, 2, () => 'A256 GCM')],
    ['newline in algorithm code', replaceField(ticket, 2, () => 'A256\nGCM')],
    ['zero expiration', replaceField(ticket, 3, () => '0')],
    ['negative expiration', replaceField(ticket, 3, () => '-1000')],
    ['leading-zero expiration', replaceField(ticket, 3, (e) => `0${e}`)],
    ['non-digit expiration', replaceField(ticket, 3, () => '1e3')],
    ['17-digit expiration', replaceField(ticket, 3, () => '1'.repeat(17))],
    ['16-digit expiration >= 2^53', replaceField(ticket, 3, () => '9007199254740992')],
    ['31-character nonce', replaceField(ticket, 4, (n) => n.slice(1))],
    ['33-character nonce', replaceField(ticket, 4, (n) => `${n}A`)],
    ['space in nonce', replaceField(ticket, 4, (n) => ` ${n.slice(1)}`)],
    ['newline in nonce', replaceField(ticket, 4, (n) => `${n}\n`)],
    ['empty body', replaceField(ticket, 5, () => '')],
    ['impossible body length', replaceField(ticket, 5, (b) => b.slice(0, 5))],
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

  const nonStringTickets: [label: string, input: unknown][] = [
    ['array wrapping a ticket', [ticket]],
    ['boxed String object', new String(ticket)],
    ['object with toString returning a ticket', { toString: () => ticket }],
  ]
  for (const [label, input] of nonStringTickets) {
    it(`rejects ${label} with MALFORMED`, async () => {
      await assertIronError(sealer.unseal(input as string), 'MALFORMED')
    })
  }

  it('rejects non-canonical body base64url with MALFORMED before key lookup', async () => {
    // 'xy' -> 4B JSON + 48B overhead = 52B (len % 3 === 1, 4 unused bits);
    // 'xyz' -> 5B JSON + 48B overhead = 53B (len % 3 === 2, 2 unused bits).
    for (const value of ['xy', 'xyz']) {
      const short = await sealer.seal(value)
      const respelled = replaceField(short, 5, nonCanonicalBase64url)
      await assertIronError(sealer.unseal(respelled), 'MALFORMED')
      await assertIronError(sealer.unseal(replaceField(respelled, 1, () => 'k9')), 'MALFORMED')
      assert.deepEqual(await sealer.unseal(short), value)
    }
  })

  const unrecognized: [label: string, input: string][] = [
    ['unlisted algorithm code', replaceField(ticket, 2, () => 'C20P')],
    ['future-shaped algorithm code', replaceField(ticket, 2, () => 'X256.TEST')],
    ['unlisted key id', replaceField(ticket, 1, () => 'k9')],
    ['omitted key id when all keys have ids', replaceField(ticket, 1, () => '')],
  ]
  for (const [label, input] of unrecognized) {
    it(`rejects ${label} with UNRECOGNIZED`, async () => {
      await assertIronError(sealer.unseal(input), 'UNRECOGNIZED')
    })
  }

  it('checks algorithm code before key id', async () => {
    const input = replaceField(
      replaceField(ticket, 1, () => 'k9'),
      2,
      () => 'C20P',
    )
    await assertIronError(sealer.unseal(input), 'UNRECOGNIZED', 'Unrecognized algorithm code "C20P"')
  })

  const tampered: [label: string, input: string][] = [
    ['flipped body start', replaceField(ticket, 5, flipFirstChar)],
    ['body swapped from another ticket', replaceField(ticket, 5, () => rotatedTicket.split('*')[5]!)],
    ['truncated body (< check value)', replaceField(ticket, 5, (b) => b.slice(0, 40))],
    ['truncated body (check value without full tag)', replaceField(ticket, 5, (b) => b.slice(0, 56))],
    ['flipped nonce', replaceField(ticket, 4, flipFirstChar)],
    ['incremented expiration', replaceField(ticket, 3, () => '1800000001001')],
    ['removed expiration', replaceField(ticket, 3, () => '')],
    ['swapped algorithm code', replaceField(ticket, 2, () => 'A256CBC.HS256')],
    ['swapped key id', replaceField(ticket, 1, () => 'k2')],
  ]
  for (const [label, input] of tampered) {
    it(`rejects ${label} with INTEGRITY`, async () => {
      await assertIronError(rotated.unseal(input), 'INTEGRITY')
    })
  }

  it('checks authentication before expiration', async () => {
    await assertIronError(lateSealer.unseal(replaceField(ticket, 5, flipFirstChar)), 'INTEGRITY')
    await assertIronError(lateSealer.unseal(ticket), 'EXPIRED')
  })
})

describe('tampering resistance', () => {
  async function assertRejected(target: Sealer, text: string): Promise<void> {
    const error = await rejectsWith(() => target.unseal(text), IronError, text)
    assert.ok(REJECTION_CODES.includes(error.code), `unexpected code ${error.code} for ${text}`)
  }

  for (const algorithm of ['aes-256-gcm', 'aes-256-ctr+hmac-sha256', 'aes-256-cbc+hmac-sha256'] as const) {
    it(`rejects every single-character edit, deletion, and insertion for ${algorithm}`, async () => {
      const target = await createSealer(K1, { algorithm, ttl: 1000, now: () => NOW })
      const genuine = await target.seal(SAMPLE_VALUE)
      const bodyStart = genuine.lastIndexOf('*') + 1

      for (let i = 0; i <= genuine.length; i++) {
        const [head, tail] = [genuine.slice(0, i), genuine.slice(i + 1)]
        const candidates = 'AB09z-_*=. \n'.split('').map((ch) => head + ch + tail)
        if (i >= bodyStart && i < genuine.length) candidates.push(head + nonCanonicalBase64url(genuine[i]!) + tail)
        candidates.push(head + tail, `${head}A${genuine.slice(i)}`, `${head}*${genuine.slice(i)}`)
        for (const candidate of candidates) {
          if (candidate !== genuine) await assertRejected(target, candidate)
        }
      }
      assert.deepEqual(await target.unseal(genuine), SAMPLE_VALUE)
    })
  }

  it('rejects empty, doubled, reversed, case-flipped, and swapped fields', async () => {
    const fields = ticket.split('*')
    const otherFields = rotatedTicket.split('*')
    for (const [i, field] of fields.entries()) {
      const variants = [
        '',
        field + field,
        field.split('').toReversed().join(''),
        field.toUpperCase(),
        field.toLowerCase(),
        otherFields[i]!,
        ...fields.filter((_, j) => j !== i),
      ]
      for (const variant of variants) {
        const candidate = replaceField(ticket, i, () => variant)
        if (candidate !== ticket) await assertRejected(sealer, candidate)
      }
    }
  })

  it('rejects all 30 cross-ticket field combinations with INTEGRITY', async () => {
    const a = ticket.split('*')
    const b = rotatedTicket.split('*')
    for (let mask = 1; mask < 31; mask++) {
      const mixed = a.map((field, i) => (i > 0 && mask & (1 << (i - 1)) ? b[i]! : field)).join('*')
      await assertIronError(rotated.unseal(mixed), 'INTEGRITY')
    }
    assert.deepEqual(await rotated.unseal(ticket), SAMPLE_VALUE)
    assert.deepEqual(await rotated.unseal(rotatedTicket), SAMPLE_VALUE)
  })
})

describe('needsReseal', () => {
  const cases: [label: string, input: unknown, expected: boolean][] = [
    ['primary key and primary algorithm', rotatedTicket, false],
    ['secondary key and secondary algorithm', ticket, true],
    ['primary key and secondary algorithm', rotatedTicket.replace('A256CBC.HS256', 'A256GCM'), true],
    ['secondary key and primary algorithm', rotatedTicket.replace('*k2*', '*k1*'), true],
    ['Fe26.2 ticket', 'Fe26.2**salt*iv*ciphertext**salt*hmac', true],
    ['undefined', undefined, true],
    ['null', null, true],
    ['number', 42, true],
    ['array', [rotatedTicket], true],
    ['boxed String', new String(rotatedTicket), true],
  ]
  for (const [label, input, expected] of cases) {
    it(`returns ${expected} for ${label}`, () => {
      assert.deepEqual(rotated.needsReseal(input as string), expected)
    })
  }

  it('works when the primary key omits id', async () => {
    const unnamed = await createSealer([KEY, K1], { algorithm: 'aes-256-gcm', now: () => NOW })
    assert.deepEqual(unnamed.needsReseal(await unnamed.seal(SAMPLE_VALUE)), false)
    assert.deepEqual(unnamed.needsReseal(ticket), true)
  })
})

describe('aad', () => {
  const cases: [label: string, aad: SealOptions['aad'], ok: boolean][] = [
    ['matching string parts', ['a', 'bc'], true],
    ['matching byte parts', [new Uint8Array([0x61]), new Uint8Array([0x62, 0x63])], true],
    ['omitted aad', undefined, false],
    ['shifted boundary', ['ab', 'c'], false],
    ['concatenated part', 'abc', false],
    ['extra empty part', ['a', 'bc', ''], false],
    ['reordered parts', ['bc', 'a'], false],
  ]
  for (const [label, aad, ok] of cases) {
    it(`${ok ? 'accepts' : 'rejects'} ${label} for ['a', 'bc']`, async () => {
      const bound = await sealer.seal(SAMPLE_VALUE, { aad: ['a', 'bc'] })
      if (ok) assert.deepEqual(await sealer.unseal(bound, { aad }), SAMPLE_VALUE)
      else await assertIronError(sealer.unseal(bound, { aad }), 'INTEGRITY')
    })
  }

  it('prepends sealer aad before per-call aad', async () => {
    const scoped = await createSealer(K1, { algorithm: 'aes-256-gcm', aad: 'session' })
    const plain = await createSealer(K1, { algorithm: 'aes-256-gcm' })
    const bound = await scoped.seal(SAMPLE_VALUE, { aad: 'user-42' })

    assert.deepEqual(await scoped.unseal(bound, { aad: 'user-42' }), SAMPLE_VALUE)
    assert.deepEqual(await plain.unseal(bound, { aad: ['session', 'user-42'] }), SAMPLE_VALUE)
    await assertIronError(scoped.unseal(bound), 'INTEGRITY')
    await assertIronError(scoped.unseal(bound, { aad: 'user-43' }), 'INTEGRITY')
    await assertIronError(plain.unseal(bound, { aad: 'user-42' }), 'INTEGRITY')
    await assertIronError(plain.unseal(bound, { aad: ['user-42', 'session'] }), 'INTEGRITY')
  })

  it('treats an empty array as omitted aad, distinct from an empty string part', async () => {
    assert.deepEqual(await sealer.unseal(await sealer.seal(SAMPLE_VALUE, { aad: [] })), SAMPLE_VALUE)
    assert.deepEqual(await sealer.unseal(ticket, { aad: [] }), SAMPLE_VALUE)
    const emptyPart = await sealer.seal(SAMPLE_VALUE, { aad: '' })
    assert.deepEqual(await sealer.unseal(emptyPart, { aad: '' }), SAMPLE_VALUE)
    await assertIronError(sealer.unseal(emptyPart), 'INTEGRITY')
    await assertIronError(sealer.unseal(emptyPart, { aad: [] }), 'INTEGRITY')
  })

  it('supports single Uint8Array aad, large aad (> 1024 bytes), and many aad parts', async () => {
    const bytes = new Uint8Array([0x00, 0x7f, 0xff])
    assert.deepEqual(await sealer.unseal(await sealer.seal(SAMPLE_VALUE, { aad: bytes }), { aad: bytes }), SAMPLE_VALUE)

    const largeAad = 'x'.repeat(2048)
    assert.deepEqual(
      await sealer.unseal(await sealer.seal(SAMPLE_VALUE, { aad: largeAad }), { aad: largeAad }),
      SAMPLE_VALUE,
    )

    const manyParts = Array.from({ length: 70_000 }, () => 'a')
    assert.deepEqual(
      await sealer.unseal(await sealer.seal(SAMPLE_VALUE, { aad: manyParts }), { aad: manyParts }),
      SAMPLE_VALUE,
    )
  })

  it('rejects invalid aad in seal and unseal', async () => {
    await assertArgError(sealer.unseal(ticket, { aad: 5 } as unknown as UnsealOptions), [TypeError, AAD_RULE])
    await assertArgError(sealer.seal(SAMPLE_VALUE, { aad: 'bad\ud83d' }), [
      RangeError,
      'aad must be well-formed Unicode',
    ])
    await assertArgError(sealer.unseal(ticket, { aad: 'bad\ud83d' }), [RangeError, 'aad must be well-formed Unicode'])
  })
})

describe('now', () => {
  const RULE = 'now must return a non-negative safe integer'
  const badClocks: [label: string, now: () => unknown, ...ArgErrorSpec][] = [
    ['fraction', () => NOW + 0.5, RangeError, `${RULE}, got 1800000000000.5`],
    ['negative number', () => -5, RangeError, `${RULE}, got -5`],
    ['NaN', () => NaN, RangeError, `${RULE}, got NaN`],
    ['null', () => null, TypeError, `${RULE}, got null`],
    ['string', () => String(NOW), TypeError, `${RULE}, got "1800000000000"`],
    ['Date', () => new Date(NOW), TypeError, `${RULE}, got an object`],
    ['undefined', () => undefined, TypeError, `${RULE}, got undefined`],
  ]
  for (const [label, now, kind, message] of badClocks) {
    it(`rejects clock returning ${label} with ${kind.name}`, async () => {
      const broken = await createSealer(K1, { algorithm: 'aes-256-gcm', ttl: 1000, now: now as () => number })
      await assertArgError(broken.seal(SAMPLE_VALUE), [kind, message])
      await assertArgError(broken.unseal(ticket), [kind, message])
    })
  }

  it('wraps thrown clock errors in TypeError with cause preserved', async () => {
    const thrown = new Error('clock failure')
    const throwing = await createSealer(K1, {
      algorithm: 'aes-256-gcm',
      ttl: 1000,
      now: () => {
        throw thrown
      },
    })
    for (const promise of [throwing.seal(SAMPLE_VALUE), throwing.unseal(ticket)]) {
      assert.deepEqual((await assertArgError(promise, [TypeError, 'now threw an error'])).cause, thrown)
    }
  })

  it('does not invoke now for non-expiring tickets', async () => {
    const unused = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => NaN })
    assert.deepEqual(await unused.unseal(await unused.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
})

describe('IronError codes', () => {
  const scenarios: Record<Exclude<IronErrorCode, 'UNSUPPORTED'>, () => Promise<unknown>> = {
    MALFORMED: () => sealer.unseal('not-a-ticket'),
    INTEGRITY: async () => {
      const other = await createSealer({ ...K2, id: 'k1' }, { algorithm: 'aes-256-gcm', now: () => NOW })
      return await other.unseal(ticket)
    },
    EXPIRED: () => lateSealer.unseal(ticket),
    UNRECOGNIZED: () => sealer.unseal(replaceField(ticket, 1, () => 'k9')),
    DECODE: async () => {
      const codec = { encode: () => new Uint8Array(1), decode: () => JSON.parse('invalid') }
      const broken = await createSealer(K1, { algorithm: 'aes-256-gcm', codec })
      return await broken.unseal(await broken.seal(SAMPLE_VALUE))
    },
    ENCODE: () => sealer.seal(undefined),
  }

  for (const [code, run] of Object.entries(scenarios) as [IronErrorCode, () => Promise<unknown>][]) {
    it(`rejects with ${code}`, async () => {
      const error = await assertIronError(run(), code)
      assert.ok(error instanceof Error)
      assert.deepEqual(error.name, 'IronError')
    })
  }

  const candidates: [key: Key, options: SealerOptions][] = [
    [{ ...K1, kdf: 'hkdf-sha3-256' }, OPTIONS],
    [K1, { algorithm: 'aes-256-ocb' }],
    [K1, { algorithm: 'aes-256-cbc+kmac256' }],
    [{ ...K1, kdf: ARGON2 }, OPTIONS],
  ]
  it('rejects with UNSUPPORTED for each primitive the runtime lacks', async () => {
    for (const [key, options] of candidates) {
      if (await runtimeSupports(key, options.algorithm)) {
        await createSealer(key, options)
        continue
      }
      const error = await assertIronError(createSealer(key, options), 'UNSUPPORTED')
      assert.ok(error instanceof Error)
      assert.deepEqual(error.name, 'IronError')
      assert.ok(error.cause instanceof Error)
    }
  })

  it('accepts a Proxy with a string-only get trap as createSealer options', async () => {
    const proxyOpts = new Proxy(OPTIONS, {
      get(target, prop, receiver) {
        if (typeof prop !== 'string') throw new TypeError('string keys only')
        return Reflect.get(target, prop, receiver)
      },
    })
    const proxied = await createSealer(K1, proxyOpts)
    assert.deepEqual(await proxied.unseal(await proxied.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
})
