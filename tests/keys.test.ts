import { assertEquals, assertMatch } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { createSealer, type Key } from 'iron-webcrypto'
import { assertCode, HASHES, KEY, VALUE, withSealer } from './helpers.ts'

const ALGORITHM = { algorithm: 'aes-256-gcm' } as const
const SECRET = new Uint8Array(32).fill(7)
const PBKDF2 = { name: 'pbkdf2-sha256', salt: 'a public salt', iterations: 2, ticketKdf: 'hkdf-sha256' } as const
const ARGON2 = { salt: 'a public salt', memory: 8, passes: 1, parallelism: 1, ticketKdf: 'hkdf-sha256' } as const

describe('kdf', () => {
  const kdfs: Key['kdf'][] = [
    ...HASHES.map((hash) => `hkdf-${hash}` as const),
    ...HASHES.map((hash) => ({ ...PBKDF2, name: `pbkdf2-${hash}` as const })),
    ...(['argon2d', 'argon2i', 'argon2id'] as const).map((name) => ({ ...ARGON2, name })),
  ]
  for (const kdf of kdfs) {
    const name = typeof kdf === 'string' ? kdf : kdf.name
    it(`${name} gives a key that unseals what it seals`, async () => {
      await withSealer({ secret: SECRET, kdf }, ALGORITHM, async (sealer) => {
        assertEquals(await sealer.unseal(await sealer.seal(VALUE)), VALUE)
      })
    })
  }

  const others: Record<string, Key> = {
    'another secret': { secret: 'another password', kdf: PBKDF2 },
    'another salt': { secret: 'a password', kdf: { ...PBKDF2, salt: 'another salt' } },
    'another number of iterations': { secret: 'a password', kdf: { ...PBKDF2, iterations: 3 } },
    'another hash': { secret: 'a password', kdf: { ...PBKDF2, name: 'pbkdf2-sha512' } },
    'another ticket KDF': { secret: 'a password', kdf: { ...PBKDF2, ticketKdf: 'hkdf-sha512' } },
    'no password KDF': { secret: 'a password', kdf: 'hkdf-sha256' },
  }
  for (const [label, key] of Object.entries(others)) {
    it(`derives another key with ${label}`, async () => {
      const sealer = await createSealer({ secret: 'a password', kdf: PBKDF2 }, ALGORITHM)
      const other = await createSealer(key, ALGORITHM)
      await assertCode(other.unseal(await sealer.seal(VALUE)), 'INTEGRITY')
    })
  }
})

describe('secret', () => {
  it('takes text as its UTF-8 bytes', async () => {
    const text = await createSealer({ secret: 'pässwörd', kdf: 'hkdf-sha256' }, ALGORITHM)
    const bytes = await createSealer({ secret: new TextEncoder().encode('pässwörd'), kdf: 'hkdf-sha256' }, ALGORITHM)
    assertEquals(await bytes.unseal(await text.seal(VALUE)), VALUE)
  })

  const imports: Record<string, Key['kdf']> = { HKDF: 'hkdf-sha256', PBKDF2 }
  for (const [name, kdf] of Object.entries(imports)) {
    it(`takes a CryptoKey of ${name} in place of the bytes`, async () => {
      const cryptoKey = await crypto.subtle.importKey('raw', SECRET, name, false, ['deriveBits'])
      const handle = await createSealer({ secret: cryptoKey, kdf }, ALGORITHM)
      const bytes = await createSealer({ secret: SECRET, kdf }, ALGORITHM)
      assertEquals(await bytes.unseal(await handle.seal(VALUE)), VALUE)
    })
  }
})

describe('id', () => {
  it('is written into the tickets of its key', async () => {
    const sealer = await createSealer({ ...KEY, id: 'key_2026-12' }, ALGORITHM)
    assertMatch(await sealer.seal(VALUE), /^Fe26\.3\*key_2026-12\*/)
  })

  it('may be left out for one key of a list', async () => {
    const sealer = await createSealer([KEY, { ...KEY, id: 'k1', secret: SECRET }], ALGORITHM)
    assertMatch(await sealer.seal(VALUE), /^Fe26\.3\*\*/)
  })
})

describe('createSealer', () => {
  const invalid: Record<string, unknown> = {
    'no keys': [],
    'an empty text secret': { ...KEY, secret: '' },
    'an empty byte secret': { ...KEY, secret: new Uint8Array() },
    'no secret': { kdf: 'hkdf-sha256' },
    'a secret that is neither text nor bytes': { ...KEY, secret: 12345 },
    'an id with a character outside its grammar': { ...KEY, id: 'a b' },
    'an id of 33 characters': { ...KEY, id: 'k'.repeat(33) },
    'an id that is not text': { ...KEY, id: 7 },
    'the same id twice': [{ ...KEY, id: 'k1' }, { ...KEY, id: 'k1' }],
    'two keys without an id': [KEY, KEY],
    'no KDF': { secret: SECRET },
    'an unknown KDF': { ...KEY, kdf: 'hkdf-md5' },
    'a password KDF given by its name alone': { ...KEY, kdf: 'pbkdf2-sha256' },
    'an unknown password KDF': { ...KEY, kdf: { ...PBKDF2, name: 'scrypt' } },
    'PBKDF2 without iterations': { ...KEY, kdf: { ...PBKDF2, iterations: undefined } },
    'PBKDF2 with 0 iterations': { ...KEY, kdf: { ...PBKDF2, iterations: 0 } },
    'an empty salt': { ...KEY, kdf: { ...PBKDF2, salt: '' } },
    'a ticket KDF that is not an HKDF': { ...KEY, kdf: { ...PBKDF2, ticketKdf: 'pbkdf2-sha256' } },
    'Argon2 with a number of passes that is not whole': { ...KEY, kdf: { ...ARGON2, name: 'argon2id', passes: 1.5 } },
  }
  for (const [label, keys] of Object.entries(invalid)) {
    it(`rejects ${label} with OPTIONS`, async () => {
      await assertCode(createSealer(keys as Key, ALGORITHM), 'OPTIONS')
    })
  }
})
