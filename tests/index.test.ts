import { assertEquals, assertInstanceOf, assertMatch, assertNotEquals } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { createSealer, type IronErrorCode, type Key, type SealerOptions, type SealOptions } from 'iron-webcrypto'
import { assertCode, KEY, VALUE } from './helpers.ts'

const NOW = 1_800_000_000_000
const K1: Key = { id: 'k1', ...KEY }
const K2: Key = { id: 'k2', secret: 'another secret, for another key', kdf: 'hkdf-sha256' }

const sealer = await createSealer(K1, { algorithm: 'aes-256-gcm', ttl: 1000, now: () => NOW })
const ticket = await sealer.seal(VALUE)

// A sealer after a rotation: it seals with a new key and a new algorithm, and still lists the earlier ones.
const rotated = await createSealer([K2, K1], { algorithm: ['aes-256-cbc+hmac-sha256', 'aes-256-gcm'], now: () => NOW })
const rotatedTicket = await rotated.seal(VALUE)

const late = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => NOW * 2 })

/** `ticket` with one of its six fields replaced. */
function withField(index: number, replace: (field: string) => string): string {
  return ticket.split('*').map((field, i) => i === index ? replace(field) : field).join('*')
}

describe('createSealer', () => {
  const invalid: Record<string, object> = {
    'no algorithm': { algorithm: undefined },
    'an empty list of algorithms': { algorithm: [] },
    'an unknown algorithm': { algorithm: 'aes-256-gmc' },
    'a cipher without a MAC': { algorithm: 'aes-256-cbc' },
    'a negative ttl': { ttl: -1 },
    'a ttl that is not a whole number': { ttl: 1.5 },
    'a ttl given as text': { ttl: '3600' },
    'a clockTolerance that is not a number': { clockTolerance: NaN },
    'an aad that is neither text nor bytes': { aad: 5 },
  }
  for (const [label, options] of Object.entries(invalid)) {
    it(`rejects ${label} with OPTIONS`, async () => {
      await assertCode(createSealer(KEY, { algorithm: 'aes-256-gcm', ...options } as SealerOptions), 'OPTIONS')
    })
  }
})

describe('seal', () => {
  it('returns a ticket with the key id, the algorithm code, the expiration, a nonce and a body', () => {
    assertMatch(ticket, /^Fe26\.3\*k1\*A256GCM\*1800000001000\*[\w-]{32}\*[\w-]+$/)
  })

  it('seals with the first key and the first algorithm', () => {
    assertMatch(rotatedTicket, /^Fe26\.3\*k2\*A256CBC\.HS256\*\*[\w-]{32}\*[\w-]+$/)
  })

  it('draws a new nonce for every ticket', async () => {
    assertNotEquals((await sealer.seal(VALUE)).split('*')[4], ticket.split('*')[4])
  })

  it('takes the ttl of a call in place of the ttl of the sealer', async () => {
    assertEquals((await sealer.seal(VALUE, { ttl: 5000 })).split('*')[3], '1800000005000')
  })

  it('writes no expiration for a ttl of 0', async () => {
    assertEquals((await sealer.seal(VALUE, { ttl: 0 })).split('*')[3], '')
  })

  const invalid: Record<string, object> = {
    'a negative ttl': { ttl: -1 },
    'a ttl that takes the expiration past the largest safe integer': { ttl: Number.MAX_SAFE_INTEGER },
    'an aad that is neither text nor bytes': { aad: 5 },
  }
  for (const [label, options] of Object.entries(invalid)) {
    it(`rejects ${label} with OPTIONS`, async () => {
      await assertCode(sealer.seal(VALUE, options as SealOptions), 'OPTIONS')
    })
  }

  it('rejects a clock that does not return whole milliseconds with OPTIONS', async () => {
    const broken = await createSealer(KEY, { algorithm: 'aes-256-gcm', ttl: 1000, now: () => NOW + 0.5 })
    await assertCode(broken.seal(VALUE), 'OPTIONS')
  })
})

describe('unseal', () => {
  it('returns the value that was sealed', async () => {
    assertEquals(await sealer.unseal(ticket), VALUE)
  })

  it('unseals a ticket of a later key and a later algorithm', async () => {
    assertEquals(await rotated.unseal(ticket), VALUE)
  })

  it('accepts a ticket for 60 seconds past its expiration, and rejects it from then on with EXPIRED', async () => {
    let now = NOW + 1000 + 59_999
    const reader = await createSealer(K1, { algorithm: 'aes-256-gcm', now: () => now })
    assertEquals(await reader.unseal(ticket), VALUE)
    now += 1
    await assertCode(reader.unseal(ticket), 'EXPIRED')
  })

  it('accepts a ticket for as long past its expiration as clockTolerance says', async () => {
    let now = NOW + 1000 - 1
    const reader = await createSealer(K1, { algorithm: 'aes-256-gcm', clockTolerance: 0, now: () => now })
    assertEquals(await reader.unseal(ticket), VALUE)
    now += 1
    await assertCode(reader.unseal(ticket), 'EXPIRED')
  })

  it('accepts a ticket without an expiration at any time', async () => {
    assertEquals(await late.unseal(await sealer.seal(VALUE, { ttl: 0 })), VALUE)
  })

  const malformed: Record<string, string> = {
    'an empty text': '',
    'another prefix': ticket.replace('Fe26.3', 'Fe26.2'),
    'a seventh field': `${ticket}*x`,
    'five fields': ticket.slice(0, ticket.lastIndexOf('*')),
    'a key id with a character outside its grammar': withField(1, () => 'k!'),
    'a key id of 33 characters': withField(1, () => 'k'.repeat(33)),
    'an expiration with a leading zero': withField(3, (expiration) => `0${expiration}`),
    'an expiration that is not digits': withField(3, () => '1e3'),
    'a nonce of 31 characters': withField(4, (nonce) => nonce.slice(1)),
    'an empty body': withField(5, () => ''),
    'padding on the body': `${ticket}=`,
    'a space in the body': withField(5, (body) => `${body.slice(0, 4)} ${body.slice(4)}`),
    'a line feed after the ticket': `${ticket}\n`,
    'a space before the ticket': ` ${ticket}`,
  }
  for (const [label, text] of Object.entries(malformed)) {
    it(`rejects ${label} with MALFORMED`, async () => {
      await assertCode(sealer.unseal(text), 'MALFORMED')
    })
  }

  // Every one of these names a key and an algorithm that `rotated` lists, so only authentication can refuse it.
  const altered: Record<string, string> = {
    'another first character in the body': withField(5, (body) => `${body[0] === 'A' ? 'B' : 'A'}${body.slice(1)}`),
    'the body of another ticket': withField(5, () => rotatedTicket.split('*')[5]!),
    'a body cut short': withField(5, (body) => body.slice(0, -4)),
    'a body of a length that base64url cannot have': withField(5, (body) => body.slice(0, 5)),
    'another first character in the nonce': withField(4, (nonce) => `${nonce[0] === 'A' ? 'B' : 'A'}${nonce.slice(1)}`),
    'the expiration raised by 1': withField(3, () => '1800000001001'),
    'the expiration removed': withField(3, () => ''),
    'the code of another listed algorithm': withField(2, () => 'A256CBC.HS256'),
    'the id of another listed key': withField(1, () => 'k2'),
  }
  for (const [label, text] of Object.entries(altered)) {
    it(`rejects a ticket with ${label} with INTEGRITY`, async () => {
      await assertCode(rotated.unseal(text), 'INTEGRITY')
    })
  }

  it('reports an altered ticket that has also expired as INTEGRITY, and the genuine one as EXPIRED', async () => {
    await assertCode(late.unseal(withField(5, (body) => `${body[0] === 'A' ? 'B' : 'A'}${body.slice(1)}`)), 'INTEGRITY')
    await assertCode(late.unseal(ticket), 'EXPIRED')
  })
})

describe('needsReseal', () => {
  const tickets: Record<string, [text: string, expected: boolean]> = {
    'a ticket of the first key and the first algorithm': [rotatedTicket, false],
    'a ticket of a later key and a later algorithm': [ticket, true],
    'a ticket of the first key and a later algorithm': [rotatedTicket.replace('A256CBC.HS256', 'A256GCM'), true],
    'a ticket of a later key and the first algorithm': [rotatedTicket.replace('*k2*', '*k1*'), true],
    'an Fe26.2 ticket': ['Fe26.2**salt*iv*ciphertext**salt*hmac', true],
  }
  for (const [label, [text, expected]] of Object.entries(tickets)) {
    it(`is ${expected} for ${label}`, () => {
      assertEquals(rotated.needsReseal(text), expected)
    })
  }
})

describe('aad', () => {
  const given: Record<string, [aad: SealOptions['aad'], accepted: boolean]> = {
    'the same parts': [['a', 'bc'], true],
    'the same parts as bytes': [[new Uint8Array([0x61]), new Uint8Array([0x62, 0x63])], true],
    'no parts': [undefined, false],
    'the same text split elsewhere': [['ab', 'c'], false],
    'the same text as one part': ['abc', false],
    'one more part, which is empty': [['a', 'bc', ''], false],
    'the parts in another order': [['bc', 'a'], false],
  }
  for (const [label, [aad, accepted]] of Object.entries(given)) {
    it(`${accepted ? 'unseals' : 'rejects with INTEGRITY'} a ticket sealed with two parts when given ${label}`, async () => {
      const bound = await sealer.seal(VALUE, { aad: ['a', 'bc'] })
      if (accepted) assertEquals(await sealer.unseal(bound, { aad }), VALUE)
      else await assertCode(sealer.unseal(bound, { aad }), 'INTEGRITY')
    })
  }

  it('reads the parts of the sealer and the parts of the call as one list', async () => {
    const session = await createSealer(K1, { algorithm: 'aes-256-gcm', aad: 'session' })
    const plain = await createSealer(K1, { algorithm: 'aes-256-gcm' })
    const bound = await session.seal(VALUE, { aad: 'user-42' })
    assertEquals(await plain.unseal(bound, { aad: ['session', 'user-42'] }), VALUE)
    await assertCode(plain.unseal(bound, { aad: 'user-42' }), 'INTEGRITY')
  })
})

const pbkdf2Key = await crypto.subtle.importKey('raw', new Uint8Array(32), 'PBKDF2', false, ['deriveBits'])
const undecodable = await createSealer(K1, {
  algorithm: 'aes-256-gcm',
  codec: { encode: () => new Uint8Array(1), decode: () => JSON.parse('not JSON') },
})

describe('IronError', () => {
  const failures: Record<IronErrorCode, [reason: string, run: () => Promise<unknown>]> = {
    OPTIONS: ['an option that is invalid', () => createSealer(KEY, { algorithm: 'nope' as 'aes-256-gcm' })],
    UNSUPPORTED: [
      'a CryptoKey that the KDF of its key cannot use',
      () => createSealer({ secret: pbkdf2Key, kdf: 'hkdf-sha256' }, { algorithm: 'aes-256-gcm' }),
    ],
    ENCODE: ['a value that the codec refuses', () => sealer.seal(undefined)],
    MALFORMED: ['a text that is not a ticket', () => sealer.unseal('not a ticket')],
    ALGORITHM: ['a ticket of an algorithm that is not listed', () => sealer.unseal(withField(2, () => 'C20P'))],
    UNKNOWN_KEY: ['a ticket of a key that is not listed', () => sealer.unseal(withField(1, () => 'k9'))],
    INTEGRITY: ['a ticket of another secret', async () => {
      const other = await createSealer({ ...K2, id: 'k1' }, { algorithm: 'aes-256-gcm', now: () => NOW })
      return await other.unseal(ticket)
    }],
    EXPIRED: ['a ticket past its expiration', () => late.unseal(ticket)],
    DECODE: ['a payload that the codec cannot decode', async () => undecodable.unseal(await undecodable.seal(VALUE))],
  }
  for (const [code, [reason, run]] of Object.entries(failures)) {
    it(`has the code ${code} for ${reason}`, async () => {
      const error = await assertCode(run(), code as IronErrorCode)
      assertInstanceOf(error, Error)
      assertEquals(error.name, 'IronError')
    })
  }
})
