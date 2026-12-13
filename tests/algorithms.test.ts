import { assert, assertEquals } from '@std/assert'
import { describe, it } from 'cross-bdd'
import { type Algorithm, createSealer, json, type Key, type SealerOptions } from 'iron-webcrypto'
import katVectors from './fixtures/fe26.3.json' with { type: 'json' }
import {
  AEAD_ALGORITHMS,
  ALGORITHM_CODES,
  ALGORITHMS,
  assertIronError,
  bytesCodec,
  countingBytes,
  flipFirstChar,
  KEY,
  LARGE_SIZES,
  reviveHex,
  SAMPLE_VALUE,
  SMALL_SIZES,
  withSealer,
} from './helpers.ts'

interface KatVector {
  name: string
  algorithm: Algorithm
  key: unknown
  aad?: unknown
  now?: number
  ticket: string
  value?: unknown
  payload?: unknown
}

describe('Fe26.3 known-answer vectors', () => {
  // Independently generated with Python (PyCryptodome + argon2-cffi).
  for (const vec of katVectors as KatVector[]) {
    it(`unseals ${vec.name}`, async () => {
      const options: SealerOptions = {
        algorithm: vec.algorithm,
        aad: reviveHex<SealerOptions['aad']>(vec.aad),
        codec: vec.payload ? bytesCodec : json,
        now: () => vec.now ?? 0,
      }
      await withSealer(reviveHex<Key>(vec.key), options, async (sealer) => {
        const expected = vec.payload ? reviveHex(vec.payload) : vec.value
        assertEquals(await sealer.unseal(vec.ticket), expected)
      })
    })
  }
})

describe('algorithms', () => {
  for (const algorithm of ALGORITHMS) {
    it(`${algorithm} round-trips with header code ${ALGORITHM_CODES[algorithm]}`, async () => {
      await withSealer(KEY, { algorithm }, async (sealer) => {
        const ticket = await sealer.seal(SAMPLE_VALUE)
        assertEquals(ticket.split('*')[2], ALGORITHM_CODES[algorithm])
        assertEquals(await sealer.unseal(ticket), SAMPLE_VALUE)
      })
    })

    it(`${algorithm} round-trips binary payloads from 0 to 49 bytes`, async () => {
      await withSealer(KEY, { algorithm, codec: bytesCodec }, async (sealer) => {
        for (const size of SMALL_SIZES) {
          const input = countingBytes(size)
          assertEquals(await sealer.unseal(await sealer.seal(input)), input)
        }
      })
    })

    it(`${algorithm} rejects tampered body, truncated body, wrong aad, and wrong key with INTEGRITY`, async () => {
      await withSealer(KEY, { algorithm }, async (sealer) => {
        const ticket = await sealer.seal(SAMPLE_VALUE, { aad: 'ctx' })
        const bodyStart = ticket.lastIndexOf('*') + 1

        // Flip both start and near-end (avoiding trailing unused base64url bits).
        for (const pos of [bodyStart, ticket.length - 3]) {
          const tampered = ticket.slice(0, pos) + flipFirstChar(ticket.slice(pos))
          await assertIronError(sealer.unseal(tampered, { aad: 'ctx' }), 'INTEGRITY')
        }
        // 3 decoded bytes: shorter than any check prefix, block, or MAC tag.
        await assertIronError(sealer.unseal(ticket.slice(0, bodyStart + 4), { aad: 'ctx' }), 'INTEGRITY')
        await assertIronError(sealer.unseal(ticket, { aad: 'other-ctx' }), 'INTEGRITY')

        const other = await createSealer({ ...KEY, secret: 'another secret that differs completely' }, { algorithm })
        const err = await assertIronError(other.unseal(ticket, { aad: 'ctx' }), 'INTEGRITY')
        assertEquals(err.cause, undefined)

        assertEquals(await sealer.unseal(ticket, { aad: 'ctx' }), SAMPLE_VALUE)
      })
    })
  }

  for (const algorithm of AEAD_ALGORITHMS) {
    it(`${algorithm} prefixes 32-byte key-commitment check before ciphertext + 16-byte tag`, async () => {
      await withSealer(KEY, { algorithm, codec: bytesCodec }, async (sealer) => {
        for (const size of SMALL_SIZES) {
          const body = (await sealer.seal(countingBytes(size))).split('*')[5]!
          assertEquals(Math.floor((body.length * 3) / 4), 32 + size + 16)
        }
      })
    })
  }

  for (const algorithm of ['aes-256-gcm', 'aes-128-ctr+hmac-sha256', 'aes-256-cbc+hmac-sha512'] as const) {
    it(`${algorithm} round-trips large payloads up to 1 MiB`, async () => {
      const sealer = await createSealer(KEY, { algorithm, codec: bytesCodec, maxLength: 2_000_000 })
      for (const size of LARGE_SIZES) {
        const payload = countingBytes(size)
        const out = await sealer.unseal(await sealer.seal(payload)) as Uint8Array
        assertEquals(out.length, size)
        assert(out.every((b, i) => b === payload[i]))
      }
    })
  }
})
