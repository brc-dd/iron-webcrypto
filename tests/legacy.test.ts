import { assert, assertEquals, assertMatch, assertNotEquals, assertStringIncludes } from '@std/assert'
import { describe, it } from 'cross-bdd'
import type { IronErrorCode } from 'iron-webcrypto'
import { defaults, type Password, type password, seal, type SealOptions, unseal } from 'iron-webcrypto/legacy'
import fixture from './fixtures/fe26.2.json' with { type: 'json' }
import { assertCode, revive, VALUE } from './helpers.ts'

interface KnownTicket {
  name: string
  sealedBy: string
  password: unknown
  options?: { encryption?: object; integrity?: object }
  /** When the ticket was sealed, for a ticket that expires. */
  now?: number
  ticket: string
  value: unknown
}

const PASSWORD = 'some_not_random_password_that_is_also_long_enough'
const KEY_BUFFER = new Uint8Array(32).fill(7)
const HOUR = 3_600_000

/** `defaults` with changes to its settings and to each of its two steps. */
function options(changes: Partial<SealOptions> = {}, encryption: object = {}, integrity: object = {}): SealOptions {
  return {
    ...defaults,
    ...changes,
    encryption: { ...defaults.encryption, ...encryption },
    integrity: { ...defaults.integrity, ...integrity },
  }
}

const CTR = options({}, { algorithm: 'aes-128-ctr' })

const sealed = await seal(VALUE, { id: 'k1', secret: PASSWORD }, options({ ttl: HOUR }))
const shortLived = await seal(VALUE, PASSWORD, options({ ttl: 1000 }))

/** `sealed` with one of its eight fields replaced. */
function withField(index: number, replace: (field: string) => string): string {
  return sealed.split('*').map((field, i) => i === index ? replace(field) : field).join('*')
}

/** A field with another first character. */
function altered(field: string): string {
  return `${field[0] === 'A' ? 'B' : 'A'}${field.slice(1)}`
}

type Failure = [code: IronErrorCode, message: string, run: () => Promise<unknown>]

describe('known tickets', () => {
  for (const { name, sealedBy, password, options: steps, now, ticket, value } of fixture as KnownTicket[]) {
    it(`unseals a ticket sealed by ${sealedBy} with ${name}`, async () => {
      // A ticket that expires is read with the clock moved back to when it was sealed.
      const clock = { localtimeOffsetMsec: now === undefined ? 0 : now - Date.now() }
      const unsealed = await unseal(ticket, revive(password), options(clock, steps?.encryption, steps?.integrity))
      assertEquals(unsealed, value)
    })
  }
})

describe('seal', () => {
  it('returns a ticket with two random salts, an IV, a ciphertext and an HMAC for a text password', async () => {
    const ticket = await seal(VALUE, PASSWORD, defaults)
    assertMatch(ticket, /^Fe26\.2\*\*[0-9a-f]{64}\*[\w-]{22}\*[\w-]+\*\*[0-9a-f]{64}\*[\w-]{43}$/)
  })

  it('returns a ticket without salts for a key buffer', async () => {
    assertMatch(await seal(VALUE, KEY_BUFFER, defaults), /^Fe26\.2\*\*\*[\w-]{22}\*[\w-]+\*\*\*[\w-]{43}$/)
  })

  it('writes the id of the password into the ticket', () => {
    assertMatch(sealed, /^Fe26\.2\*k1\*/)
  })

  it('writes the clock plus localtimeOffsetMsec plus ttl as the expiration', async () => {
    const before = Date.now()
    const ticket = await seal(VALUE, PASSWORD, options({ ttl: 1000, localtimeOffsetMsec: 5000 }))
    const expiration = Number(ticket.split('*')[5])
    assert(before + 6000 <= expiration && expiration <= Date.now() + 6000)
  })

  it('draws new salts and a new IV for every ticket', async () => {
    const [first, second] = [await seal(VALUE, PASSWORD, defaults), await seal(VALUE, PASSWORD, defaults)]
    for (const field of [2, 3, 6]) assertNotEquals(first.split('*')[field], second.split('*')[field])
  })

  it('rounds saltBits up to whole bytes', async () => {
    const ticket = await seal(VALUE, PASSWORD, options({}, { saltBits: 12 }, { saltBits: 12 }))
    assertMatch(ticket, /^Fe26\.2\*\*[0-9a-f]{4}\*[\w-]{22}\*[\w-]+\*\*[0-9a-f]{4}\*[\w-]{43}$/)
  })

  const failures: Record<string, Failure> = {
    'an id with a character outside its grammar': [
      'OPTIONS',
      'Invalid password id',
      () => seal(VALUE, { id: 'a-b', secret: PASSWORD }, defaults),
    ],
    'a ttl given as text': [
      'OPTIONS',
      'Bad options: ttl',
      () => seal(VALUE, PASSWORD, options({ ttl: '3600' as unknown as number })),
    ],
    'a clock offset given as text': [
      'OPTIONS',
      'Bad options: localtimeOffsetMsec',
      () => seal(VALUE, PASSWORD, options({ localtimeOffsetMsec: '5' as unknown as number })),
    ],
    'no saltBits': [
      'OPTIONS',
      'Missing salt and saltBits options',
      () => seal(VALUE, PASSWORD, options({}, { saltBits: undefined })),
    ],
    'a cipher key buffer that is larger than the key': [
      'OPTIONS',
      'Key buffer (password) too large',
      () => seal(VALUE, KEY_BUFFER, CTR),
    ],
    'a value that JSON cannot represent': [
      'ENCODE',
      'Data is not JSON serializable',
      () => seal(new Date(0), PASSWORD, defaults),
    ],
    'an encode that returns something other than text': [
      'ENCODE',
      'Data is not JSON serializable',
      () => seal(VALUE, PASSWORD, options({ encode: () => 5 as unknown as string })),
    ],
  }
  for (const [label, [code, message, run]] of Object.entries(failures)) {
    it(`rejects ${label} with ${code}: ${message}`, async () => {
      await assertCode(run(), code, message)
    })
  }
})

describe('unseal', () => {
  const separate = { encryption: PASSWORD, integrity: KEY_BUFFER }
  const passwords: Record<string, [toSeal: password.Hash[string], toUnseal: Password | password.Hash, SealOptions?]> = {
    'a text password': [PASSWORD, PASSWORD],
    'a text password, with aes-128-ctr': [PASSWORD, PASSWORD, CTR],
    'a key buffer': [KEY_BUFFER, KEY_BUFFER],
    'a password with an id, given back in a set': [{ id: 'k1', secret: PASSWORD }, {
      k1: PASSWORD,
      k0: 'x'.repeat(32),
    }],
    'a password with an id, given back alone': [{ id: 'k1', secret: PASSWORD }, PASSWORD],
    'a password without an id, given back as the default of a set': [PASSWORD, { default: PASSWORD }],
    'a password for each step': [separate, { default: separate }],
  }
  for (const [label, [toSeal, toUnseal, settings = defaults]] of Object.entries(passwords)) {
    it(`returns the value that was sealed with ${label}`, async () => {
      assertEquals(await unseal(await seal(VALUE, toSeal, settings), toUnseal, settings), VALUE)
    })
  }

  it('returns the text of a custom encode to a custom decode, a leading byte-order mark included', async () => {
    const textual = options({ encode: (data) => `﻿${data}`, decode: (text) => text })
    assertEquals(await unseal(await seal('text', PASSWORD, textual), PASSWORD, textual), '﻿text')
  })

  it('accepts a ticket for timestampSkewSec past its expiration, and rejects it after that with EXPIRED', async () => {
    const soon = options({ localtimeOffsetMsec: 30_000 })
    const later = options({ localtimeOffsetMsec: 120_000 })
    assertEquals(await unseal(shortLived, PASSWORD, soon), VALUE)
    await assertCode(unseal(shortLived, PASSWORD, later), 'EXPIRED', 'Expired seal')
  })

  const failures: Record<string, Failure> = {
    'a ticket of seven fields': [
      'MALFORMED',
      'Incorrect number of sealed components',
      () => unseal(sealed.split('*').slice(1).join('*'), PASSWORD, defaults),
    ],
    'another prefix': [
      'MALFORMED',
      'Wrong mac prefix',
      () => unseal(sealed.replace('Fe26.2', 'Fe26.3'), PASSWORD, defaults),
    ],
    'an expiration that is not a number': [
      'MALFORMED',
      'Invalid expiration',
      () => unseal(withField(5, () => 'abc'), PASSWORD, defaults),
    ],
    'an id that the passwords do not have': [
      'UNKNOWN_KEY',
      'Cannot find password: k1',
      () => unseal(sealed, { k2: PASSWORD }, defaults),
    ],
    'an id that only the prototype of the passwords has': [
      'UNKNOWN_KEY',
      'Cannot find password: constructor',
      () => unseal(withField(1, () => 'constructor'), { k1: PASSWORD }, defaults),
    ],
    'no id, when the passwords have no default': [
      'UNKNOWN_KEY',
      'Cannot find password: default',
      () => unseal(shortLived, { k1: PASSWORD }, defaults),
    ],
    'no password': [
      'OPTIONS',
      'Empty password',
      () => unseal(sealed, undefined as unknown as Password, defaults),
    ],
    'a password of fewer characters than minPasswordlength': [
      'OPTIONS',
      'Password string too short (min 32 characters required)',
      () => unseal(sealed, 'short', defaults),
    ],
    'a key buffer that is smaller than the key': [
      'OPTIONS',
      'Key buffer (password) too small',
      () => unseal(sealed, new Uint8Array(31), defaults),
    ],
    'options without the two steps': [
      'OPTIONS',
      'Bad options',
      () => unseal(sealed, PASSWORD, { ttl: 0 } as SealOptions),
    ],
    'an unknown algorithm': [
      'OPTIONS',
      'Unknown algorithm: sha512',
      () => unseal(sealed, PASSWORD, options({}, {}, { algorithm: 'sha512' })),
    ],
  }
  for (const [label, [code, message, run]] of Object.entries(failures)) {
    it(`rejects ${label} with ${code}: ${message}`, async () => {
      await assertCode(run(), code, message)
    })
  }

  const tampered: Record<string, string> = {
    'another id': withField(1, () => 'k2'),
    'another encryption salt': withField(2, altered),
    'another IV': withField(3, altered),
    'another ciphertext': withField(4, altered),
    'the expiration raised by 1': withField(5, (expiration) => String(Number(expiration) + 1)),
    'the expiration removed': withField(5, () => ''),
    'another integrity salt': withField(6, altered),
    'another HMAC': withField(7, altered),
    'padding on the HMAC': `${sealed}=`,
    'a line feed after the ticket': `${sealed}\n`,
  }
  for (const [label, ticket] of Object.entries(tampered)) {
    it(`rejects a ticket with ${label} with INTEGRITY: Bad hmac value`, async () => {
      await assertCode(unseal(ticket, PASSWORD, defaults), 'INTEGRITY', 'Bad hmac value')
    })
  }

  it('rejects a ticket of another password with INTEGRITY: Bad hmac value', async () => {
    await assertCode(unseal(sealed, PASSWORD.toUpperCase(), defaults), 'INTEGRITY', 'Bad hmac value')
  })

  it('reports an altered ticket that has also expired as INTEGRITY, and the genuine one as EXPIRED', async () => {
    const later = options({ localtimeOffsetMsec: 2 * HOUR })
    await assertCode(unseal(withField(4, altered), PASSWORD, later), 'INTEGRITY', 'Bad hmac value')
    await assertCode(unseal(sealed, PASSWORD, later), 'EXPIRED', 'Expired seal')
  })

  it('rejects a payload that is not JSON with DECODE', async () => {
    const ticket = await seal(VALUE, PASSWORD, options({ encode: () => 'not JSON' }))
    const error = await assertCode(unseal(ticket, PASSWORD, defaults), 'DECODE')
    assertStringIncludes(error.message, 'Failed parsing sealed object JSON: ')
  })

  it('rejects a payload that is not valid UTF-8 with DECODE', async () => {
    // Sealed with PASSWORD and the defaults. Its payload is the five bytes 22 61 ff 62 22.
    const ticket = [
      'Fe26.2',
      '',
      'e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0',
      'wMHCw8TFxsfIycrLzM3Ozw',
      'tJWNgcIgjOmdvWHzcxAHwQ',
      '',
      'f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1',
      '1JIqa4Q28XQgZlceYswbTHvo8WaXatz9FBYVuXiS1HU',
    ].join('*')
    const error = await assertCode(unseal(ticket, PASSWORD, options({ decode: (text) => text })), 'DECODE')
    assertStringIncludes(error.message, 'Failed parsing sealed object JSON: ')
  })
})
