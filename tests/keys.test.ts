import { assert, assertEquals, assertMatch } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { createSealer, type Key } from 'iron-webcrypto'
import katVectors from './fixtures/fe26.3.json' with { type: 'json' }
import {
  type ArgErrorSpec,
  ARGON2,
  assertArgError,
  assertIronError,
  DEFAULT_ALG,
  HASHES,
  KEY,
  PASSWORD,
  PBKDF2,
  reviveHex,
  SAMPLE_VALUE,
  utf8,
  withSealer,
} from './helpers.ts'

const RAW_SECRET = new Uint8Array(32).fill(7)

async function assertEquivalentKeys(a: Key, b: Key): Promise<void> {
  await withSealer(a, DEFAULT_ALG, async (sealerA) => {
    const sealerB = await createSealer(b, DEFAULT_ALG)
    assertEquals(await sealerB.unseal(await sealerA.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
}

describe('KDFs', () => {
  const allKdfs: Key['kdf'][] = [
    ...HASHES.map((h) => `hkdf-${h}` as const),
    ...HASHES.map((h) => ({ ...PBKDF2, name: `pbkdf2-${h}` as const })),
    ...(['argon2d', 'argon2i', 'argon2id'] as const).map((name) => ({ ...ARGON2, name })),
  ]
  for (const kdf of allKdfs) {
    const name = typeof kdf === 'string' ? kdf : kdf.name
    it(`${name} seals and unseals`, async () => {
      await withSealer({ secret: RAW_SECRET, kdf }, DEFAULT_ALG, async (sealer) => {
        assertEquals(await sealer.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
      })
    })
  }

  const distinctKeys: [label: string, key: Key][] = [
    ['different secret', { secret: PASSWORD.toUpperCase(), kdf: PBKDF2 }],
    ['different salt', { secret: PASSWORD, kdf: { ...PBKDF2, salt: 'other salt' } }],
    ['different iterations', { secret: PASSWORD, kdf: { ...PBKDF2, iterations: 3 } }],
    ['different PBKDF2 hash', { secret: PASSWORD, kdf: { ...PBKDF2, name: 'pbkdf2-sha512' } }],
    ['different ticketKdf', { secret: PASSWORD, kdf: { ...PBKDF2, ticketKdf: 'hkdf-sha512' } }],
    ['direct HKDF instead of PBKDF2', { secret: PASSWORD, kdf: 'hkdf-sha256' }],
  ]
  for (const [label, otherKey] of distinctKeys) {
    it(`derives a distinct key for ${label}`, async () => {
      const base = await createSealer({ secret: PASSWORD, kdf: PBKDF2 }, DEFAULT_ALG)
      const other = await createSealer(otherKey, DEFAULT_ALG)
      await assertIronError(other.unseal(await base.seal(SAMPLE_VALUE)), 'INTEGRITY')
    })
  }

  it('does not Unicode-normalize secrets (NFC vs NFD differ)', async () => {
    const nfc = await createSealer({ secret: 'caf\u00e9'.repeat(8), kdf: PBKDF2 }, DEFAULT_ALG)
    const nfd = await createSealer({ secret: 'cafe\u0301'.repeat(8), kdf: PBKDF2 }, DEFAULT_ALG)
    await assertIronError(nfd.unseal(await nfc.seal(SAMPLE_VALUE)), 'INTEGRITY')
  })

  it('treats string salts as UTF-8 bytes', async () => {
    await assertEquivalentKeys(
      { secret: PASSWORD, kdf: { ...PBKDF2, salt: 'sél 🧂' } },
      { secret: PASSWORD, kdf: { ...PBKDF2, salt: utf8('sél 🧂') } },
    )
  })

  // Master keys independently computed with Python hashlib and argon2-cffi 25.1.0 (Argon2id v19).
  it('matches external PBKDF2-SHA256 master key KAT', async () => {
    const vec = katVectors.find((v) => v.name === 'pbkdf2-sha256 + aes-256-gcm')!
    const fromPassword = await createSealer(reviveHex<Key>(vec.key), DEFAULT_ALG)
    const master = reviveHex<Uint8Array>({ hex: '4d2138a7310351031a21a111bb2d489d66eb0ef87bf3591ebd0f45fc5775683c' })
    const fromMaster = await createSealer({ secret: master, kdf: 'hkdf-sha256' }, DEFAULT_ALG)
    assertEquals(await fromPassword.unseal(vec.ticket), vec.value)
    assertEquals(await fromMaster.unseal(vec.ticket), vec.value)
  })

  it('matches external Argon2id master key KAT', async () => {
    const kdf = {
      name: 'argon2id',
      salt: 'éééé',
      memory: 32,
      passes: 2,
      parallelism: 2,
      ticketKdf: 'hkdf-sha256',
    } as const
    const master = reviveHex<Uint8Array>({ hex: 'be8441b04605c4b5a9d85dc328563daa7b3db94ddd6c9928e01dcdd297dfa9da' })
    await assertEquivalentKeys({ secret: 'e\u0301\u5bc6'.repeat(6), kdf }, { secret: master, kdf: 'hkdf-sha256' })
  })
})

describe('secrets', () => {
  it('encodes string secrets as UTF-8', async () => {
    const text = 'a sécret thät is löng enough 🔑'
    await assertEquivalentKeys({ secret: text, kdf: 'hkdf-sha256' }, { secret: utf8(text), kdf: 'hkdf-sha256' })
  })

  for (const [alg, kdf] of [['HKDF', 'hkdf-sha256'], ['PBKDF2', PBKDF2]] as const) {
    it(`accepts a pre-imported ${alg} CryptoKey`, async () => {
      const cryptoKey = await crypto.subtle.importKey('raw', RAW_SECRET, alg, false, ['deriveBits'])
      await assertEquivalentKeys({ secret: cryptoKey, kdf }, { secret: RAW_SECRET, kdf })
    })
  }

  const lengthCases: [label: string, secret: string | Uint8Array, ok: boolean][] = [
    ['32 bytes', new Uint8Array(32).fill(1), true],
    ['31 bytes', new Uint8Array(31).fill(1), false],
    ['32 ASCII chars (32B)', 'k'.repeat(32), true],
    ['31 ASCII chars (31B)', 'k'.repeat(31), false],
    ['16 two-byte chars (32B)', 'é'.repeat(16), true],
    ['15 two-byte + 1 ASCII char (31B)', `${'é'.repeat(15)}e`, false],
  ]
  for (const [kdfLabel, kdf] of [['HKDF', 'hkdf-sha256'], ['PBKDF2', PBKDF2]] as const) {
    for (const [label, secret, ok] of lengthCases) {
      it(`${ok ? 'accepts' : 'rejects'} ${label} for ${kdfLabel}`, async () => {
        const creating = createSealer({ secret, kdf }, DEFAULT_ALG)
        if (ok) {
          const s = await creating
          assertEquals(await s.unseal(await s.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
        } else {
          await assertArgError(creating, [RangeError, 'secret must have at least 32 bytes'])
        }
      })
    }
  }

  it('never mutates caller secret or salt buffers on success or failure', async () => {
    const secret = new Uint8Array(32).fill(7)
    const short = new Uint8Array(31).fill(7)
    const salt = new Uint8Array(16).fill(9)

    await createSealer({ secret, kdf: { ...PBKDF2, salt } }, DEFAULT_ALG)
    await assertArgError(createSealer({ secret, kdf: { ...PBKDF2, salt, iterations: 0 } }, DEFAULT_ALG), [
      RangeError,
      'iterations must be a positive integer, not 0',
    ])
    await assertArgError(createSealer({ secret: short, kdf: 'hkdf-sha256' }, DEFAULT_ALG), [
      RangeError,
      'secret must have at least 32 bytes',
    ])

    assertEquals(secret, new Uint8Array(32).fill(7))
    assertEquals(short, new Uint8Array(31).fill(7))
    assertEquals(salt, new Uint8Array(16).fill(9))
  })
})

describe('key IDs', () => {
  it('writes key id into ticket header (up to 32 chars)', async () => {
    const id = 'k'.repeat(32)
    const s1 = await createSealer({ ...KEY, id: 'key_2026-12' }, DEFAULT_ALG)
    assertMatch(await s1.seal(SAMPLE_VALUE), /^Fe26\.3\*key_2026-12\*/)

    const s2 = await createSealer({ ...KEY, id }, DEFAULT_ALG)
    const ticket = await s2.seal(SAMPLE_VALUE)
    assertEquals(ticket.split('*')[1], id)
    assertEquals(await s2.unseal(ticket), SAMPLE_VALUE)
  })

  it('allows one unnamed key in a key list and compares IDs case-sensitively', async () => {
    const withUnnamed = await createSealer([KEY, { ...KEY, id: 'k1', secret: RAW_SECRET }], DEFAULT_ALG)
    assertMatch(await withUnnamed.seal(SAMPLE_VALUE), /^Fe26\.3\*\*/)

    const lower = await createSealer({ ...KEY, id: 'k1' }, DEFAULT_ALG)
    const upper = await createSealer({ ...KEY, id: 'K1' }, DEFAULT_ALG)
    const both = await createSealer([{ ...KEY, id: 'K1' }, { ...KEY, id: 'k1', secret: RAW_SECRET }], DEFAULT_ALG)
    await assertIronError(upper.unseal(await lower.seal(SAMPLE_VALUE)), 'UNRECOGNIZED')
    assertEquals(await both.unseal(await upper.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
})

const pbkdf2Key = await crypto.subtle.importKey('raw', RAW_SECRET, 'PBKDF2', false, ['deriveBits'])
const deriveKeyOnly = await crypto.subtle.importKey('raw', RAW_SECRET, 'HKDF', false, ['deriveKey'])

describe('key validation', () => {
  const ID_MSG = 'A key id must be at most 32 characters of A-Z a-z 0-9 _ -'
  const KDF_MSG = 'kdf must be the name of an HKDF or the settings of a password KDF'
  const KDF_NAME_MSG = 'kdf.name must be the name of a PBKDF2 or of an Argon2'
  const SECRET_KIND = 'secret must be a string, a Uint8Array or a CryptoKey'
  const BAD_CRYPTO_KEY = "secret must be a CryptoKey of this key's KDF that allows deriveBits"
  const SHORT_SECRET = 'secret must have at least 32 bytes'

  const invalidCases: [label: string, keys: unknown, ...ArgErrorSpec][] = [
    ['empty key list', [], RangeError, 'At least one key is required'],
    ['null key', null, TypeError, 'A key must be an object'],
    ['string key', KEY.secret, TypeError, 'A key must be an object'],
    ['sparse key list hole', [KEY, , { ...KEY, id: 'k1' }], TypeError, 'A key must be an object'],
    ['empty string secret', { ...KEY, secret: '' }, RangeError, SHORT_SECRET],
    ['empty Uint8Array secret', { ...KEY, secret: new Uint8Array() }, RangeError, SHORT_SECRET],
    ['missing secret', { kdf: 'hkdf-sha256' }, TypeError, SECRET_KIND],
    ['numeric secret', { ...KEY, secret: 12345 }, TypeError, SECRET_KIND],
    ['ArrayBuffer secret', { ...KEY, secret: new ArrayBuffer(32) }, TypeError, SECRET_KIND],
    [
      'lone surrogate secret',
      { ...KEY, secret: `${KEY.secret}\ud83d` },
      RangeError,
      'secret must be well-formed Unicode',
    ],
    ['CryptoKey with mismatched KDF', { secret: pbkdf2Key, kdf: 'hkdf-sha256' }, RangeError, BAD_CRYPTO_KEY],
    ['CryptoKey without deriveBits usage', { secret: deriveKeyOnly, kdf: 'hkdf-sha256' }, RangeError, BAD_CRYPTO_KEY],
    ['invalid id characters', { ...KEY, id: 'a b' }, RangeError, `${ID_MSG}, not "a b"`],
    ['33-character id', { ...KEY, id: 'k'.repeat(33) }, RangeError, `${ID_MSG}, not "${'k'.repeat(33)}"`],
    ['numeric id', { ...KEY, id: 7 }, TypeError, `${ID_MSG}, not 7`],
    ['null id', { ...KEY, id: null }, TypeError, `${ID_MSG}, not null`],
    [
      'duplicate non-empty id',
      [{ ...KEY, id: 'k1' }, { ...KEY, id: 'k1' }],
      RangeError,
      'Two keys have the id "k1": every key needs an id of its own',
    ],
    ['duplicate missing id', [KEY, KEY], RangeError, 'Two keys have no id: only one key may go without'],
    ['missing kdf', { secret: RAW_SECRET }, TypeError, `${KDF_MSG}, not undefined`],
    ['null kdf', { ...KEY, kdf: null }, TypeError, `${KDF_MSG}, not null`],
    ['unknown kdf', { ...KEY, kdf: 'hkdf-md5' }, RangeError, `${KDF_MSG}, not "hkdf-md5"`],
    ['bare pbkdf2 string', { ...KEY, kdf: 'pbkdf2-sha256' }, RangeError, `${KDF_MSG}, not "pbkdf2-sha256"`],
    [
      'HKDF object without salt',
      { ...KEY, kdf: { name: 'hkdf-sha256' } },
      TypeError,
      'salt must be a string or a Uint8Array',
    ],
    [
      'unknown password KDF name',
      { ...KEY, kdf: { ...PBKDF2, name: 'scrypt' } },
      RangeError,
      `${KDF_NAME_MSG}, not "scrypt"`,
    ],
    [
      'missing password KDF name',
      { ...KEY, kdf: { ...PBKDF2, name: undefined } },
      TypeError,
      `${KDF_NAME_MSG}, not undefined`,
    ],
    [
      'PBKDF2 missing iterations',
      { ...KEY, kdf: { ...PBKDF2, iterations: undefined } },
      TypeError,
      'iterations must be a positive integer, not undefined',
    ],
    [
      'PBKDF2 zero iterations',
      { ...KEY, kdf: { ...PBKDF2, iterations: 0 } },
      RangeError,
      'iterations must be a positive integer, not 0',
    ],
    [
      'PBKDF2 string iterations',
      { ...KEY, kdf: { ...PBKDF2, iterations: '1000' } },
      TypeError,
      'iterations must be a positive integer, not "1000"',
    ],
    [
      'missing salt',
      { ...KEY, kdf: { ...PBKDF2, salt: undefined } },
      TypeError,
      'salt must be a string or a Uint8Array',
    ],
    ['empty salt', { ...KEY, kdf: { ...PBKDF2, salt: '' } }, RangeError, 'salt must not be empty'],
    ['numeric salt', { ...KEY, kdf: { ...PBKDF2, salt: 16 } }, TypeError, 'salt must be a string or a Uint8Array'],
    [
      'lone surrogate salt',
      { ...KEY, kdf: { ...PBKDF2, salt: 'salt-\udc00' } },
      RangeError,
      'salt must be well-formed Unicode',
    ],
    [
      'non-HKDF ticketKdf',
      { ...KEY, kdf: { ...PBKDF2, ticketKdf: 'pbkdf2-sha256' } },
      RangeError,
      'kdf.ticketKdf must be the name of an HKDF, not "pbkdf2-sha256"',
    ],
    [
      'missing ticketKdf',
      { ...KEY, kdf: { ...PBKDF2, ticketKdf: undefined } },
      TypeError,
      'kdf.ticketKdf must be the name of an HKDF, not undefined',
    ],
    [
      'Argon2 fractional passes',
      { ...KEY, kdf: { ...ARGON2, passes: 1.5 } },
      RangeError,
      'passes must be a positive integer, not 1.5',
    ],
    [
      'Argon2 zero parallelism',
      { ...KEY, kdf: { ...ARGON2, parallelism: 0 } },
      RangeError,
      'parallelism must be a positive integer, not 0',
    ],
    [
      'Argon2 missing memory',
      { ...KEY, kdf: { ...ARGON2, memory: undefined } },
      TypeError,
      'memory must be a positive integer, not undefined',
    ],
  ]

  for (const [label, keys, kind, message] of invalidCases) {
    it(`rejects ${label} with ${kind.name}`, async () => {
      await assertArgError(createSealer(keys as Key, DEFAULT_ALG), [kind, message])
    })
  }

  it('validates all keys before running any expensive KDF', async () => {
    const slow = { secret: PASSWORD, kdf: { ...PBKDF2, iterations: 50_000_000 } }
    const start = Date.now()
    await assertArgError(createSealer([slow, { ...KEY, id: 'a b' }], DEFAULT_ALG), [RangeError, `${ID_MSG}, not "a b"`])
    await assertArgError(createSealer([slow, slow], DEFAULT_ALG), [
      RangeError,
      'Two keys have no id: only one key may go without',
    ])
    assert(Date.now() - start < 1000)
  })
})
