import { assertEquals } from '@std/assert'
import { describe, it } from 'cross-bdd'
import type { Algorithm, Key, SealerOptions } from 'iron-webcrypto'
import tickets from './fixtures/fe26.3.json' with { type: 'json' }
import { ALGORITHMS, assertCode, KEY, revive, VALUE, withSealer } from './helpers.ts'

describe('known tickets', () => {
  for (const { name, algorithm, key, aad, now, ticket, value } of tickets) {
    it(`unseals ticket ${name}, sealed with ${algorithm}`, async () => {
      const options = { algorithm: algorithm as Algorithm, aad: revive<SealerOptions['aad']>(aad), now: () => now }
      await withSealer(revive<Key>(key), options, async (sealer) => {
        assertEquals(await sealer.unseal(ticket), value)
      })
    })
  }
})

describe('every algorithm', () => {
  for (const algorithm of ALGORITHMS) {
    it(`${algorithm} unseals what it seals`, async () => {
      await withSealer(KEY, { algorithm }, async (sealer) => {
        assertEquals(await sealer.unseal(await sealer.seal(VALUE)), VALUE)
      })
    })

    it(`${algorithm} rejects an altered body and another aad with INTEGRITY`, async () => {
      await withSealer(KEY, { algorithm }, async (sealer) => {
        const ticket = await sealer.seal(VALUE, { aad: 'context' })
        const start = ticket.lastIndexOf('*') + 1
        // The last character can hold unused bits, so the end of the body is altered three characters before it.
        for (const at of [start, ticket.length - 3]) {
          const altered = ticket.slice(0, at) + (ticket[at] === 'A' ? 'B' : 'A') + ticket.slice(at + 1)
          await assertCode(sealer.unseal(altered, { aad: 'context' }), 'INTEGRITY')
        }
        await assertCode(sealer.unseal(ticket, { aad: 'another context' }), 'INTEGRITY')
        assertEquals(await sealer.unseal(ticket, { aad: 'context' }), VALUE)
      })
    })
  }
})
