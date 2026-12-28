// @ts-check
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import vm from 'node:vm'

import * as Iron from 'iron-webcrypto'

import { registerTests } from './suite.mjs'

registerTests(Iron, crypto, { describe, it, assert, createHmac })

describe('cross-realm Uint8Array keys', () => {
  it('accepts Uint8Array secrets, iv, and decrypt data from another realm', async () => {
    const rawKey = vm.runInNewContext('new Uint8Array(32).fill(7)')
    const sealed = await Iron.seal(crypto, { ok: true }, { id: 'f', secret: rawKey }, Iron.defaults)
    assert.deepEqual(await Iron.unseal(crypto, sealed, { f: { secret: rawKey } }, Iron.defaults), { ok: true })

    const directSealed = await Iron.seal(crypto, { ok: true }, rawKey, Iron.defaults)
    assert.deepEqual(await Iron.unseal(crypto, directSealed, rawKey, Iron.defaults), { ok: true })

    const iv = vm.runInNewContext('new Uint8Array(16).fill(3)')
    const { encrypted, key } = await Iron.encrypt(crypto, rawKey, { ...Iron.defaults.encryption, iv }, 'hello')
    const foreignCt = vm.runInNewContext('Uint8Array.from(bytes)', { bytes: Array.from(encrypted) })
    assert.equal(await Iron.decrypt(crypto, rawKey, { ...Iron.defaults.encryption, iv: key.iv }, foreignCt), 'hello')

    const foreignAb = vm.runInNewContext('new ArrayBuffer(32)')
    await assert.rejects(Iron.seal(crypto, { ok: true }, foreignAb, Iron.defaults), { message: 'Empty password' })
  })
})
