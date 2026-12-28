import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { runInNewContext } from 'node:vm'

import { createSealer, type Key } from 'iron-webcrypto'

import vectors from './fixtures/fe26.3.json' with { type: 'json' }
import {
  type ArgErrorSpec,
  ARGON2,
  assertArgError,
  assertIronError,
  HASHES,
  KEY,
  OPTIONS,
  PASSWORD,
  PBKDF2,
  reviveHex,
  SAMPLE_VALUE,
  utf8,
  withSealer,
} from './helpers.ts'

const RAW_SECRET = new Uint8Array(32).fill(7)
const SHORT_SECRET = 'key.secret must be at least 32 bytes'

async function assertSameKey(a: Key, b: Key): Promise<void> {
  await withSealer(a, OPTIONS, async (sealerA) => {
    const sealerB = await createSealer(b, OPTIONS)
    assert.deepEqual(await sealerB.unseal(await sealerA.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
}

describe('KDFs', () => {
  const kdfs: Key['kdf'][] = [
    ...HASHES.map((hash) => `hkdf-${hash}` as const),
    ...HASHES.map((hash) => ({ ...PBKDF2, name: `pbkdf2-${hash}` as const })),
    ...(['argon2d', 'argon2i', 'argon2id'] as const).map((name) => ({ ...ARGON2, name })),
  ]
  for (const kdf of kdfs) {
    const name = typeof kdf === 'string' ? kdf : kdf.name
    it(`round-trips with ${name}`, async () => {
      await withSealer({ secret: RAW_SECRET, kdf }, OPTIONS, async (sealer) => {
        assert.deepEqual(await sealer.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
      })
    })
  }

  const distinctKeys: [label: string, key: Key][] = [
    ['different secret', { secret: PASSWORD.toUpperCase(), kdf: PBKDF2 }],
    ['different salt', { secret: PASSWORD, kdf: { ...PBKDF2, salt: 'different-salt' } }],
    ['different iterations', { secret: PASSWORD, kdf: { ...PBKDF2, iterations: 3 } }],
    ['different PBKDF2 hash', { secret: PASSWORD, kdf: { ...PBKDF2, name: 'pbkdf2-sha512' } }],
    ['different ticketKdf', { secret: PASSWORD, kdf: { ...PBKDF2, ticketKdf: 'hkdf-sha512' } }],
    ['HKDF instead of PBKDF2', { secret: PASSWORD, kdf: 'hkdf-sha256' }],
  ]
  for (const [label, otherKey] of distinctKeys) {
    it(`derives an incompatible key for ${label}`, async () => {
      const sealer = await createSealer({ secret: PASSWORD, kdf: PBKDF2 }, OPTIONS)
      const other = await createSealer(otherKey, OPTIONS)
      await assertIronError(other.unseal(await sealer.seal(SAMPLE_VALUE)), 'INTEGRITY')
    })
  }

  it('derives incompatible keys across HKDF hashes', async () => {
    const a = await createSealer({ secret: RAW_SECRET, kdf: 'hkdf-sha256' }, OPTIONS)
    const b = await createSealer({ secret: RAW_SECRET, kdf: 'hkdf-sha512' }, OPTIONS)
    await assertIronError(b.unseal(await a.seal(SAMPLE_VALUE)), 'INTEGRITY')
  })

  const distinctArgon2: [label: string, key: Key][] = [
    ['different variant', { secret: PASSWORD, kdf: { ...ARGON2, name: 'argon2i' } }],
    ['different salt', { secret: PASSWORD, kdf: { ...ARGON2, salt: 'other-public-salt' } }],
    ['different memory', { secret: PASSWORD, kdf: { ...ARGON2, memory: 16 } }],
    ['different passes', { secret: PASSWORD, kdf: { ...ARGON2, passes: 2 } }],
    ['different parallelism', { secret: PASSWORD, kdf: { ...ARGON2, parallelism: 2, memory: 16 } }],
    ['different ticketKdf', { secret: PASSWORD, kdf: { ...ARGON2, ticketKdf: 'hkdf-sha512' } }],
  ]
  for (const [label, otherKey] of distinctArgon2) {
    it(`derives an incompatible Argon2 key for ${label}`, async () => {
      await withSealer({ secret: PASSWORD, kdf: ARGON2 }, OPTIONS, async (sealer) => {
        const other = await createSealer(otherKey, OPTIONS)
        await assertIronError(other.unseal(await sealer.seal(SAMPLE_VALUE)), 'INTEGRITY')
      })
    })
  }

  it('does not Unicode-normalize secret strings', async () => {
    const nfc = await createSealer({ secret: 'caf\u00e9'.repeat(8), kdf: PBKDF2 }, OPTIONS)
    const nfd = await createSealer({ secret: 'cafe\u0301'.repeat(8), kdf: PBKDF2 }, OPTIONS)
    await assertIronError(nfd.unseal(await nfc.seal(SAMPLE_VALUE)), 'INTEGRITY')
  })

  it('UTF-8 encodes string salts', async () => {
    await assertSameKey(
      { secret: PASSWORD, kdf: { ...PBKDF2, salt: 'sél 🧂' } },
      { secret: PASSWORD, kdf: { ...PBKDF2, salt: utf8('sél 🧂') } },
    )
  })

  it('matches known PBKDF2 master key from reference vector', async () => {
    const vector = vectors.find(({ name }) => name === 'pbkdf2-sha256 + aes-256-gcm')!
    const fromPassphrase = await createSealer(reviveHex(vector.key) as Key, OPTIONS)
    const master = reviveHex({ hex: '02cb3a22f7bd15a762238463872ec89c52c50d3ee717618269fc0fc286010ebf' }) as Uint8Array
    const fromMaster = await createSealer({ secret: master, kdf: 'hkdf-sha256' }, OPTIONS)
    assert.deepEqual(await fromPassphrase.unseal(vector.ticket), vector.value)
    assert.deepEqual(await fromMaster.unseal(vector.ticket), vector.value)
  })

  it('matches known Argon2id master key', async () => {
    const kdf = {
      name: 'argon2id',
      salt: 'éééé', // 8 UTF-8 bytes
      memory: 32,
      passes: 2,
      parallelism: 2,
      ticketKdf: 'hkdf-sha256',
    } as const
    const master = reviveHex({ hex: 'be8441b04605c4b5a9d85dc328563daa7b3db94ddd6c9928e01dcdd297dfa9da' }) as Uint8Array
    await assertSameKey({ secret: 'e\u0301\u5bc6'.repeat(6), kdf }, { secret: master, kdf: 'hkdf-sha256' })
  })
})

describe('secrets', () => {
  it('UTF-8 encodes secret strings', async () => {
    const text = 'a sécret thät is löng enough 🔑'
    await assertSameKey({ secret: text, kdf: 'hkdf-sha256' }, { secret: utf8(text), kdf: 'hkdf-sha256' })
  })

  for (const [name, kdf] of [
    ['HKDF', 'hkdf-sha256'],
    ['PBKDF2', PBKDF2],
  ] as const) {
    it(`accepts a CryptoKey for ${name}`, async () => {
      const cryptoKey = await crypto.subtle.importKey('raw', RAW_SECRET, name, false, ['deriveBits'])
      await assertSameKey({ secret: cryptoKey, kdf }, { secret: RAW_SECRET, kdf })
    })
  }

  it('accepts a raw-secret CryptoKey for Argon2id', async () => {
    await withSealer({ secret: RAW_SECRET, kdf: ARGON2 }, OPTIONS, async (rawSealer) => {
      const cryptoKey = await crypto.subtle.importKey('raw-secret' as 'raw', RAW_SECRET, 'Argon2id', false, [
        'deriveBits',
      ])
      const ckSealer = await createSealer({ secret: cryptoKey, kdf: ARGON2 }, OPTIONS)
      assert.deepEqual(await ckSealer.unseal(await rawSealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
    })
  })

  it('accepts a non-zero byteOffset subarray and SharedArrayBuffer-backed Uint8Array secret', async () => {
    const padded = new Uint8Array(RAW_SECRET.length + 16).fill(0xff)
    padded.set(RAW_SECRET, 8)
    await assertSameKey(
      { secret: padded.subarray(8, 8 + RAW_SECRET.length), kdf: 'hkdf-sha256' },
      { secret: RAW_SECRET, kdf: 'hkdf-sha256' },
    )
    const shared = new Uint8Array(new SharedArrayBuffer(RAW_SECRET.length))
    shared.set(RAW_SECRET)
    await assertSameKey({ secret: shared, kdf: 'hkdf-sha256' }, { secret: RAW_SECRET, kdf: 'hkdf-sha256' })
  })

  const lengthCases: [label: string, secret: string | Uint8Array, ok: boolean][] = [
    ['32 bytes', new Uint8Array(32).fill(1), true],
    ['31 bytes', new Uint8Array(31).fill(1), false],
    ['32 ASCII chars', 'k'.repeat(32), true],
    ['31 ASCII chars', 'k'.repeat(31), false],
    ['16 two-byte UTF-8 chars (32 bytes)', 'é'.repeat(16), true],
    ['15 two-byte + 1 ASCII char (31 bytes)', `${'é'.repeat(15)}e`, false],
  ]
  for (const [name, kdf] of [
    ['HKDF', 'hkdf-sha256'],
    ['PBKDF2', PBKDF2],
  ] as const) {
    for (const [label, secret, ok] of lengthCases) {
      it(`${ok ? 'accepts' : 'rejects'} ${label} for ${name}`, async () => {
        const creating = createSealer({ secret, kdf }, OPTIONS)
        if (ok) {
          const sealer = await creating
          assert.deepEqual(await sealer.unseal(await sealer.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
        } else {
          await assertArgError(creating, [RangeError, SHORT_SECRET])
        }
      })
    }
  }

  it('never mutates caller byte buffers', async () => {
    const secret = new Uint8Array(32).fill(7)
    const short = new Uint8Array(31).fill(7)
    const salt = new Uint8Array(16).fill(9)

    await createSealer({ secret, kdf: { ...PBKDF2, salt } }, OPTIONS)
    await assertArgError(createSealer({ secret, kdf: { ...PBKDF2, salt, iterations: 0 } }, OPTIONS), [
      RangeError,
      'kdf.iterations must be an integer between 1 and 4294967295, got 0',
    ])
    await assertArgError(createSealer({ secret: short, kdf: 'hkdf-sha256' }, OPTIONS), [RangeError, SHORT_SECRET])

    assert.deepEqual(secret, new Uint8Array(32).fill(7))
    assert.deepEqual(short, new Uint8Array(31).fill(7))
    assert.deepEqual(salt, new Uint8Array(16).fill(9))
  })
})

describe('key ids', () => {
  for (const id of ['key_2026-12', 'k'.repeat(32)]) {
    it(`embeds key id "${id}" in sealed tickets`, async () => {
      const sealer = await createSealer({ ...KEY, id }, OPTIONS)
      const ticket = await sealer.seal(SAMPLE_VALUE)
      assert.deepEqual(ticket.split('*')[1], id)
      assert.deepEqual(await sealer.unseal(ticket), SAMPLE_VALUE)
    })
  }

  it('allows one key without an id alongside named keys', async () => {
    const sealer = await createSealer([KEY, { ...KEY, id: 'k1', secret: RAW_SECRET }], OPTIONS)
    assert.match(await sealer.seal(SAMPLE_VALUE), /^Fe26\.3\*\*/)
  })

  it('treats key ids as case-sensitive', async () => {
    const lower = await createSealer({ ...KEY, id: 'k1' }, OPTIONS)
    const upper = await createSealer({ ...KEY, id: 'K1' }, OPTIONS)
    const both = await createSealer(
      [
        { ...KEY, id: 'K1' },
        { ...KEY, id: 'k1', secret: RAW_SECRET },
      ],
      OPTIONS,
    )
    await assertIronError(upper.unseal(await lower.seal(SAMPLE_VALUE)), 'UNRECOGNIZED')
    assert.deepEqual(await both.unseal(await upper.seal(SAMPLE_VALUE)), SAMPLE_VALUE)
  })
})

const pbkdf2Key = await crypto.subtle.importKey('raw', RAW_SECRET, 'PBKDF2', false, ['deriveBits'])
const hkdfKey = await crypto.subtle.importKey('raw', RAW_SECRET, 'HKDF', false, ['deriveBits'])
const deriveKeyOnly = await crypto.subtle.importKey('raw', RAW_SECRET, 'HKDF', false, ['deriveKey'])

describe('key validation', () => {
  const ID_RULE = 'key.id must be 0 to 32 characters of [A-Za-z0-9_-]'
  const KDF_RULE = 'key.kdf must be an HKDF name or PBKDF2/Argon2 options'
  const KDF_NAME_RULE = 'kdf.name must be a PBKDF2 or Argon2 algorithm name'
  const TICKET_KDF_RULE = 'kdf.ticketKdf must be an HKDF name'
  const SECRET_RULE = 'key.secret must be a string, Uint8Array, or CryptoKey'
  const CRYPTO_KEY_RULE = 'key.secret CryptoKey must match the key KDF and allow deriveBits'
  const SALT_RULE = 'kdf.salt must be a string or Uint8Array'

  const invalidCases: [label: string, keys: unknown, ...ArgErrorSpec][] = [
    ['empty key list', [], RangeError, 'keys must not be empty'],
    ['null key', null, TypeError, 'key must be an object'],
    ['string key', KEY.secret, TypeError, 'key must be an object'],
    ['key list with hole', [KEY, , { ...KEY, id: 'k1' }], TypeError, 'key must be an object'],
    ['empty string secret', { ...KEY, secret: '' }, RangeError, SHORT_SECRET],
    ['empty Uint8Array secret', { ...KEY, secret: new Uint8Array() }, RangeError, SHORT_SECRET],
    ['missing secret', { kdf: 'hkdf-sha256' }, TypeError, SECRET_RULE],
    ['numeric secret', { ...KEY, secret: 12345 }, TypeError, SECRET_RULE],
    ['ArrayBuffer secret', { ...KEY, secret: new ArrayBuffer(32) }, TypeError, SECRET_RULE],
    [
      'lone surrogate secret',
      { ...KEY, secret: `${KEY.secret as string}\ud83d` },
      RangeError,
      'key.secret must be well-formed Unicode',
    ],
    [
      'CryptoKey for wrong KDF (PBKDF2 -> HKDF)',
      { secret: pbkdf2Key, kdf: 'hkdf-sha256' },
      RangeError,
      CRYPTO_KEY_RULE,
    ],
    ['CryptoKey for wrong KDF (HKDF -> PBKDF2)', { secret: hkdfKey, kdf: PBKDF2 }, RangeError, CRYPTO_KEY_RULE],
    ['CryptoKey without deriveBits', { secret: deriveKeyOnly, kdf: 'hkdf-sha256' }, RangeError, CRYPTO_KEY_RULE],
    ['invalid char in id', { ...KEY, id: 'a b' }, RangeError, `${ID_RULE}, got "a b"`],
    ['33-character id', { ...KEY, id: 'k'.repeat(33) }, RangeError, `${ID_RULE}, got "${'k'.repeat(33)}"`],
    ['numeric id', { ...KEY, id: 7 }, TypeError, `${ID_RULE}, got 7`],
    ['null id', { ...KEY, id: null }, TypeError, `${ID_RULE}, got null`],
    [
      'duplicate key id',
      [
        { ...KEY, id: 'k1' },
        { ...KEY, id: 'k1' },
      ],
      RangeError,
      'key.id "k1" is duplicated',
    ],
    ['two keys without id', [KEY, KEY], RangeError, 'only one key may omit id'],
    ['missing kdf', { secret: RAW_SECRET }, TypeError, `${KDF_RULE}, got undefined`],
    ['null kdf', { ...KEY, kdf: null }, TypeError, `${KDF_RULE}, got null`],
    ['unknown kdf', { ...KEY, kdf: 'hkdf-md5' }, RangeError, `${KDF_RULE}, got "hkdf-md5"`],
    ['removed sha1 hkdf', { ...KEY, kdf: 'hkdf-sha1' }, RangeError, `${KDF_RULE}, got "hkdf-sha1"`],
    ['HMAC as kdf', { ...KEY, kdf: 'hmac-sha256' }, RangeError, `${KDF_RULE}, got "hmac-sha256"`],
    [
      'Object.prototype method as kdf',
      { ...KEY, kdf: 'hkdf-toString' },
      RangeError,
      `${KDF_RULE}, got "hkdf-toString"`,
    ],
    ['PBKDF2 string without options', { ...KEY, kdf: 'pbkdf2-sha256' }, RangeError, `${KDF_RULE}, got "pbkdf2-sha256"`],
    ['HKDF object as kdf', { ...KEY, kdf: { name: 'hkdf-sha256' } }, RangeError, `${KDF_NAME_RULE}, got "hkdf-sha256"`],
    [
      'Object.prototype method as kdf.name',
      { ...KEY, kdf: { ...PBKDF2, name: 'toString' } },
      RangeError,
      `${KDF_NAME_RULE}, got "toString"`,
    ],
    ['unknown kdf.name', { ...KEY, kdf: { ...PBKDF2, name: 'scrypt' } }, RangeError, `${KDF_NAME_RULE}, got "scrypt"`],
    [
      'removed sha1 pbkdf2',
      { ...KEY, kdf: { ...PBKDF2, name: 'pbkdf2-sha1' } },
      RangeError,
      `${KDF_NAME_RULE}, got "pbkdf2-sha1"`,
    ],
    [
      'removed sha1 ticketKdf',
      { ...KEY, kdf: { ...PBKDF2, ticketKdf: 'hkdf-sha1' } },
      RangeError,
      'kdf.ticketKdf must be an HKDF name, got "hkdf-sha1"',
    ],
    ['missing kdf.name', { ...KEY, kdf: { ...PBKDF2, name: undefined } }, TypeError, `${KDF_NAME_RULE}, got undefined`],
    [
      'missing iterations',
      { ...KEY, kdf: { ...PBKDF2, iterations: undefined } },
      TypeError,
      'kdf.iterations must be an integer between 1 and 4294967295, got undefined',
    ],
    [
      'zero iterations',
      { ...KEY, kdf: { ...PBKDF2, iterations: 0 } },
      RangeError,
      'kdf.iterations must be an integer between 1 and 4294967295, got 0',
    ],
    [
      'iterations >= 2^32',
      { ...KEY, kdf: { ...PBKDF2, iterations: 2 ** 32 } },
      RangeError,
      'kdf.iterations must be an integer between 1 and 4294967295, got 4294967296',
    ],
    [
      'string iterations',
      { ...KEY, kdf: { ...PBKDF2, iterations: '1000' } },
      TypeError,
      'kdf.iterations must be an integer between 1 and 4294967295, got "1000"',
    ],
    ['missing salt', { ...KEY, kdf: { ...PBKDF2, salt: undefined } }, TypeError, SALT_RULE],
    ['empty PBKDF2 string salt', { ...KEY, kdf: { ...PBKDF2, salt: '' } }, RangeError, 'kdf.salt must not be empty'],
    [
      'empty PBKDF2 Uint8Array salt',
      { ...KEY, kdf: { ...PBKDF2, salt: new Uint8Array() } },
      RangeError,
      'kdf.salt must not be empty',
    ],
    ['numeric salt', { ...KEY, kdf: { ...PBKDF2, salt: 16 } }, TypeError, SALT_RULE],
    [
      'lone surrogate salt',
      { ...KEY, kdf: { ...PBKDF2, salt: 'salt-\udc00' } },
      RangeError,
      'kdf.salt must be well-formed Unicode',
    ],
    [
      'non-HKDF ticketKdf',
      { ...KEY, kdf: { ...PBKDF2, ticketKdf: 'pbkdf2-sha256' } },
      RangeError,
      `${TICKET_KDF_RULE}, got "pbkdf2-sha256"`,
    ],
    [
      'missing ticketKdf',
      { ...KEY, kdf: { ...PBKDF2, ticketKdf: undefined } },
      TypeError,
      `${TICKET_KDF_RULE}, got undefined`,
    ],
    [
      'short Argon2 string salt (< 8 bytes)',
      { ...KEY, kdf: { ...ARGON2, salt: '1234567' } },
      RangeError,
      'kdf.salt must be at least 8 bytes for Argon2',
    ],
    [
      'short Argon2 Uint8Array salt (< 8 bytes)',
      { ...KEY, kdf: { ...ARGON2, salt: new Uint8Array(7) } },
      RangeError,
      'kdf.salt must be at least 8 bytes for Argon2',
    ],
    [
      'Argon2 memory >= 2^32',
      { ...KEY, kdf: { ...ARGON2, memory: 2 ** 32 } },
      RangeError,
      'kdf.memory must be an integer between 8 and 4294967295, got 4294967296',
    ],
    [
      'zero Argon2 passes',
      { ...KEY, kdf: { ...ARGON2, passes: 0 } },
      RangeError,
      'kdf.passes must be an integer between 1 and 4294967295, got 0',
    ],
    [
      'Argon2 passes >= 2^32',
      { ...KEY, kdf: { ...ARGON2, passes: 2 ** 32 } },
      RangeError,
      'kdf.passes must be an integer between 1 and 4294967295, got 4294967296',
    ],
    [
      'Argon2 memory below 8 * parallelism',
      { ...KEY, kdf: { ...ARGON2, parallelism: 2, memory: 15 } },
      RangeError,
      'kdf.memory must be an integer between 16 and 4294967295, got 15',
    ],
    [
      'Argon2 parallelism above 2^24 - 1',
      { ...KEY, kdf: { ...ARGON2, parallelism: 2 ** 24 } },
      RangeError,
      'kdf.parallelism must be an integer between 1 and 16777215, got 16777216',
    ],
    [
      'fractional Argon2 passes',
      { ...KEY, kdf: { ...ARGON2, passes: 1.5 } },
      RangeError,
      'kdf.passes must be an integer between 1 and 4294967295, got 1.5',
    ],
    [
      'zero Argon2 parallelism',
      { ...KEY, kdf: { ...ARGON2, parallelism: 0 } },
      RangeError,
      'kdf.parallelism must be an integer between 1 and 16777215, got 0',
    ],
    [
      'missing Argon2 memory',
      { ...KEY, kdf: { ...ARGON2, memory: undefined } },
      TypeError,
      'kdf.memory must be an integer between 8 and 4294967295, got undefined',
    ],
  ]

  for (const [label, keys, kind, message] of invalidCases) {
    it(`rejects ${label} with ${kind.name}`, async () => {
      await assertArgError(createSealer(keys as Key, OPTIONS), [kind, message])
    })
  }

  it('validates all keys before running any KDF', async () => {
    const slow = { secret: PASSWORD, kdf: { ...PBKDF2, iterations: 50_000_000 } }
    const start = Date.now()
    await assertArgError(createSealer([slow, { ...KEY, id: 'a b' }], OPTIONS), [RangeError, `${ID_RULE}, got "a b"`])
    await assertArgError(createSealer([slow, slow], OPTIONS), [RangeError, 'only one key may omit id'])
    assert.ok(Date.now() - start < 1000)
  })

  it('accepts cross-realm Uint8Array secrets, salts, and aad', async () => {
    const secret = runInNewContext('new Uint8Array(32).fill(5)')
    const salt = runInNewContext('new Uint8Array(16).fill(9)')
    const aad = runInNewContext('Uint8Array.from([1, 2, 3])')
    const sealer = await createSealer({ secret, kdf: { ...PBKDF2, salt } }, { ...OPTIONS, aad })
    const ticket = await sealer.seal({ ok: true }, { aad })
    assert.deepEqual(await sealer.unseal(ticket, { aad }), { ok: true })

    const foreignAb = runInNewContext('new ArrayBuffer(32)')
    await assertArgError(createSealer({ secret: foreignAb, kdf: 'hkdf-sha256' }, OPTIONS), [
      TypeError,
      'key.secret must be a string, Uint8Array, or CryptoKey',
    ])
  })
})
