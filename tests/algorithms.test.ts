import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { type Algorithm, createSealer, json, type Key, type SealerOptions } from 'iron-webcrypto'

import vectors from './fixtures/fe26.3.json' with { type: 'json' }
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

interface Fe263Vector {
  name: string
  algorithm: Algorithm
  key: unknown
  aad?: unknown
  now?: number
  ticket: string
  value?: unknown
  payload?: unknown
}

describe('Fe26.3 reference vectors', () => {
  // Generated independently using Node.js OpenSSL primitives (node:crypto).
  for (const vector of vectors as Fe263Vector[]) {
    it(`unseals ${vector.name}`, async () => {
      const options: SealerOptions = {
        algorithm: vector.algorithm,
        aad: reviveHex(vector.aad) as SealerOptions['aad'],
        codec: vector.payload ? bytesCodec : json,
        now: () => vector.now ?? 0,
      }
      await withSealer(reviveHex(vector.key) as Key, options, async (sealer) => {
        const expected = vector.payload ? reviveHex(vector.payload) : vector.value
        assert.deepEqual(await sealer.unseal(vector.ticket), expected)
      })
    })
  }
})

describe('algorithms', () => {
  for (const algorithm of ALGORITHMS) {
    it(`round-trips ${algorithm} with wire code ${ALGORITHM_CODES[algorithm]}`, async () => {
      await withSealer(KEY, { algorithm }, async (sealer) => {
        const ticket = await sealer.seal(SAMPLE_VALUE)
        assert.deepEqual(ticket.split('*')[2], ALGORITHM_CODES[algorithm])
        assert.deepEqual(await sealer.unseal(ticket), SAMPLE_VALUE)
      })
    })

    it(`round-trips 0 to 49 byte payloads with ${algorithm}`, async () => {
      await withSealer(KEY, { algorithm, codec: bytesCodec }, async (sealer) => {
        for (const size of SMALL_SIZES) {
          const payload = countingBytes(size)
          assert.deepEqual(await sealer.unseal(await sealer.seal(payload)), payload)
        }
      })
    })

    it(`rejects tampered, truncated, wrong-aad, and wrong-key tickets with INTEGRITY for ${algorithm}`, async () => {
      await withSealer(KEY, { algorithm }, async (sealer) => {
        const ticket = await sealer.seal(SAMPLE_VALUE, { aad: 'user-42' })
        const bodyStart = ticket.lastIndexOf('*') + 1

        for (const pos of [bodyStart, ticket.length - 3]) {
          const tampered = ticket.slice(0, pos) + flipFirstChar(ticket.slice(pos))
          await assertIronError(sealer.unseal(tampered, { aad: 'user-42' }), 'INTEGRITY')
        }
        // 3 bytes: shorter than any check value, cipher block, or MAC tag.
        await assertIronError(sealer.unseal(ticket.slice(0, bodyStart + 4), { aad: 'user-42' }), 'INTEGRITY')
        await assertIronError(sealer.unseal(ticket, { aad: 'user-43' }), 'INTEGRITY')

        const other = await createSealer({ ...KEY, secret: 'another-completely-different-secret!' }, { algorithm })
        const error = await assertIronError(other.unseal(ticket, { aad: 'user-42' }), 'INTEGRITY')
        assert.deepEqual(error.cause, undefined)

        assert.deepEqual(await sealer.unseal(ticket, { aad: 'user-42' }), SAMPLE_VALUE)
      })
    })
  }

  for (const algorithm of AEAD_ALGORITHMS) {
    it(`prepends 32-byte check value and appends 16-byte tag for ${algorithm}`, async () => {
      await withSealer(KEY, { algorithm, codec: bytesCodec }, async (sealer) => {
        for (const size of SMALL_SIZES) {
          const body = (await sealer.seal(countingBytes(size))).split('*')[5]!
          assert.deepEqual(Math.floor((body.length * 3) / 4), 32 + size + 16)
        }
      })
    })
  }

  for (const algorithm of ['aes-256-gcm', 'aes-128-ctr+hmac-sha256', 'aes-256-cbc+hmac-sha512'] as const) {
    it(`round-trips large payloads (32 KiB to 1 MiB) with ${algorithm}`, async () => {
      const sealer = await createSealer(KEY, { algorithm, codec: bytesCodec, maxLength: 2_000_000 })
      for (const size of LARGE_SIZES) {
        const payload = countingBytes(size)
        assert.deepEqual(await sealer.unseal(await sealer.seal(payload)), payload)
      }
    })
  }
})
