import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'

import * as Iron from 'iron-webcrypto'

describe('Iron', () => {
  const obj = { a: 1, b: 2, c: [3, 4, 5], d: { e: 'f' } }
  const password = 'some_not_random_password_that_is_also_long_enough'

  it('turns object into a ticket then parses the ticket successfully', async () => {
    const sealed = await Iron.seal(obj, password, Iron.defaults)
    const unsealed = await Iron.unseal(sealed, { default: password }, Iron.defaults)
    assert.deepEqual(unsealed, obj)
  })

  it('seals and unseals object with expiration', async () => {
    const options = Iron.clone(Iron.defaults)
    options.ttl = 200
    const sealed = await Iron.seal(obj, password, options)
    const unsealed = await Iron.unseal(sealed, { default: password }, Iron.defaults)
    assert.deepEqual(unsealed, obj)
  })

  it('seals and unseals object with expiration and time offset', async () => {
    const options = Iron.clone(Iron.defaults)
    options.ttl = 200
    options.localtimeOffsetMsec = -100_000
    const sealed = await Iron.seal(obj, password, options)
    const options2 = Iron.clone(Iron.defaults)
    options2.localtimeOffsetMsec = -100_000
    const unsealed = await Iron.unseal(sealed, { default: password }, options2)
    assert.deepEqual(unsealed, obj)
  })

  it('seals and unseals object with fractional localtimeOffsetMsec', async () => {
    const options = Iron.clone(Iron.defaults)
    options.ttl = 60_000
    options.localtimeOffsetMsec = 100.5
    const sealed = await Iron.seal(obj, password, options)
    const unsealed = await Iron.unseal(sealed, password, options)
    assert.deepEqual(unsealed, obj)
  })

  it('seals and unseals object without time offset', async () => {
    const options = Iron.clone(Iron.defaults)
    options.ttl = 200
    // @ts-expect-error testing omitted localtimeOffsetMsec
    delete options.localtimeOffsetMsec
    const sealed = await Iron.seal(obj, password, options)
    const options2 = Iron.clone(Iron.defaults)
    // @ts-expect-error testing omitted localtimeOffsetMsec
    delete options2.localtimeOffsetMsec
    const unsealed = await Iron.unseal(sealed, { default: password }, options2)
    assert.deepEqual(unsealed, obj)
  })

  it('turns object into a ticket then parses the ticket successfully (password buffer)', async () => {
    const key = Iron.randomBits(256)
    const sealed = await Iron.seal(obj, key, Iron.defaults)
    const unsealed = await Iron.unseal(sealed, key, Iron.defaults)
    assert.deepEqual(unsealed, obj)
  })

  it('turns object into a ticket then parses the ticket successfully (password buffer in object)', async () => {
    const key = Iron.randomBits(256)
    const sealed = await Iron.seal(obj, key, Iron.defaults)
    const unsealed = await Iron.unseal(sealed, { default: key }, Iron.defaults)
    assert.deepEqual(unsealed, obj)
  })

  it('does not mutate caller password buffers and snapshots them before await', async () => {
    const key = Iron.randomBits(256)
    const copy = new Uint8Array(key)
    const sealPromise = Iron.seal(obj, key, Iron.defaults)
    key.fill(0)
    const sealed = await sealPromise
    const unsealKey = new Uint8Array(copy)
    const unsealPromise = Iron.unseal(sealed, unsealKey, Iron.defaults)
    unsealKey.fill(0)
    assert.deepEqual(await unsealPromise, obj)
  })

  it('accepts SharedArrayBuffer-backed Uint8Array passwords and data', async () => {
    const sab = new SharedArrayBuffer(32)
    const key = new Uint8Array(sab)
    key.set(Iron.randomBits(256))
    const sealed = await Iron.seal(obj, key, Iron.defaults)
    assert.deepEqual(await Iron.unseal(sealed, key, Iron.defaults), obj)

    const dataSab = new SharedArrayBuffer(4)
    const data = new Uint8Array(dataSab)
    data.set([116, 101, 115, 116])
    const { encrypted, key: encKey } = await Iron.encrypt(key, Iron.defaults.encryption, data)
    assert.equal(await Iron.decrypt(key, { ...Iron.defaults.encryption, iv: encKey.iv }, encrypted), 'test')
  })

  it('fails to turn object into a ticket (password buffer too short)', async () => {
    const key = Iron.randomBits(128)
    await assertRejects(Iron.seal(obj, key, Iron.defaults), 'Key buffer (password) too small')
  })

  it('fails to turn object into a ticket (failed to stringify object)', async () => {
    const cyclic: unknown[] = []
    cyclic[0] = cyclic
    const key = Iron.randomBits(128)
    await assertRejects(Iron.seal(cyclic, key, Iron.defaults), 'Data is not JSON serializable')
  })

  it('enforces lossless JSON serialization', async () => {
    class SubArray extends Array {}
    const sub = new SubArray()
    sub.push(1, 2)
    const withExtra = Object.assign([1, 2], { extra: 3 })
    const withToJson = Object.assign([1, 2], { toJSON: () => 'x' })
    const sparse = [1, , 3]
    const withSymbol = { [Symbol('k')]: 1 }
    const withNonEnum = Object.defineProperty({}, 'a', { value: 1, enumerable: false })

    for (const bad of [
      Number.NaN,
      Infinity,
      -Infinity,
      undefined,
      1n,
      new Date(),
      new Map(),
      new Set(),
      /re/,
      sub,
      withExtra,
      withToJson,
      sparse,
      withSymbol,
      withNonEnum,
      [undefined],
    ]) {
      await assertRejects(Iron.seal(bad, password, Iron.defaults), 'Data is not JSON serializable')
    }

    // DAG aliasing, null-prototype objects, undefined object properties, and -0 are valid
    const shared = { x: 1 }
    const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, { k: 'v' })
    const valid = { a: shared, b: shared, c: nullProto, d: undefined, e: -0 }
    const sealed = await Iron.seal(valid, password, Iron.defaults)
    assert.deepEqual(await Iron.unseal(sealed, password, Iron.defaults), {
      a: { x: 1 },
      b: { x: 1 },
      c: { k: 'v' },
      e: 0,
    })
  })

  it('turns object into a ticket then parses the ticket successfully (password object)', async () => {
    const sealed = await Iron.seal(obj, { id: '1', secret: password }, Iron.defaults)
    const unsealed = await Iron.unseal(sealed, { '1': password }, Iron.defaults)
    assert.deepEqual(unsealed, obj)
  })

  it('handles separate password buffers and strings (password object)', async () => {
    const key = { id: '1', encryption: Iron.randomBits(256), integrity: Iron.randomBits(256) }
    const sealed = await Iron.seal(obj, key, Iron.defaults)
    const unsealed = await Iron.unseal(sealed, { '1': key }, Iron.defaults)
    assert.deepEqual(unsealed, obj)

    const strKey = {
      id: '2',
      secret: undefined as unknown as string,
      encryption: password,
      integrity: password + '_integrity',
    }
    const sealed2 = await Iron.seal(obj, strKey, Iron.defaults)
    assert.deepEqual(await Iron.unseal(sealed2, { '2': strKey }, Iron.defaults), obj)
  })

  it('handles a common password buffer (password object)', async () => {
    const key = { id: '1', secret: Iron.randomBits(256) }
    const sealed = await Iron.seal(obj, key, Iron.defaults)
    const unsealed = await Iron.unseal(sealed, { '1': key }, Iron.defaults)
    assert.deepEqual(unsealed, obj)
  })

  it('fails to parse a sealed object when password not found', async () => {
    const sealed = await Iron.seal(obj, { id: '1', secret: password }, Iron.defaults)
    await assertRejects(Iron.unseal(sealed, { '2': password }, Iron.defaults), 'Cannot find password: 1')
  })

  describe('randomBits()', () => {
    it('rounds up non-multiple-of-8 bit counts and rejects invalid counts', () => {
      assert.equal(Iron.randomBits(1).length, 1)
      assert.equal(Iron.randomBits(12).length, 2)
      assert.equal(Iron.randomBits(128).length, 16)
      assert.throws(() => Iron.randomBits(0), /Invalid random bits count/)
      assert.throws(() => Iron.randomBits(-8), /Invalid random bits count/)
      assert.throws(() => Iron.randomBits(Number.NaN), /Invalid random bits count/)
      assert.throws(() => Iron.randomBits(Infinity), /Invalid random bits count/)
    })
  })

  describe('generateKey()', () => {
    it('returns an error when password is missing', async () => {
      // @ts-expect-error testing null password
      await assertRejects(Iron.generateKey(null, null), 'Empty password')
    })

    it('returns an error when password is too short', async () => {
      await assertRejects(
        Iron.generateKey('password', Iron.defaults.encryption),
        'Password string too short (min 32 characters required)',
      )
    })

    it('returns an error when options are missing', async () => {
      // @ts-expect-error testing null options
      await assertRejects(Iron.generateKey(password, null), 'Bad options')
      // @ts-expect-error testing string options
      await assertRejects(Iron.generateKey(password, 'abc'), 'Bad options')
    })

    it('returns an error when an unknown or prototype algorithm is specified', async () => {
      // @ts-expect-error testing unknown algorithm
      await assertRejects(Iron.generateKey(password, { algorithm: 'unknown' }), 'Unknown algorithm: unknown')
      // @ts-expect-error testing prototype algorithm
      await assertRejects(Iron.generateKey(password, { algorithm: 'toString' }), 'Unknown algorithm: toString')
    })

    it('returns an error when no salt and no salt bits are provided', async () => {
      const options = { algorithm: 'sha256' as const, iterations: 2, minPasswordlength: 32 }
      await assertRejects(Iron.generateKey(password, options), 'Missing salt and saltBits options')
    })

    it('returns an error when invalid salt bits are provided', async () => {
      const options = {
        saltBits: 999_999_999_999_999,
        algorithm: 'sha256' as const,
        iterations: 2,
        minPasswordlength: 32,
      }
      await assertRejects(Iron.generateKey(password, options), [
        'Invalid typed array length', // node
        'Array buffer allocation failed', // deno
        'length too large', // bun (older versions)
        'Out of memory', // bun
      ])
    })

    it('validates iterations and minPasswordlength', async () => {
      await assertRejects(
        Iron.generateKey(password, { ...Iron.defaults.encryption, iterations: 0 }),
        'Bad options: iterations',
      )
      await assertRejects(
        Iron.generateKey(password, { ...Iron.defaults.encryption, minPasswordlength: Number.NaN }),
        'Bad options: minPasswordlength',
      )
    })
  })

  describe('encrypt()', () => {
    it('returns an error when password is missing or algorithm is not a cipher', async () => {
      // @ts-expect-error testing null password
      await assertRejects(Iron.encrypt(null, null, 'data'), 'Empty password')
      // @ts-expect-error testing integrity algorithm in encrypt
      await assertRejects(Iron.encrypt(password, Iron.defaults.integrity, 'data'), 'Unknown algorithm: sha256')
    })
  })

  describe('decrypt()', () => {
    it('returns an error when password is missing or algorithm is not a cipher', async () => {
      // @ts-expect-error testing null password
      await assertRejects(Iron.decrypt(null, null, 'data'), 'Empty password')
      // @ts-expect-error testing integrity algorithm in decrypt
      await assertRejects(Iron.decrypt(password, Iron.defaults.integrity, 'data'), 'Unknown algorithm: sha256')
    })
  })

  describe('hmacWithPassword()', () => {
    it('returns an error when password is missing or algorithm is not a MAC', async () => {
      // @ts-expect-error testing null password
      await assertRejects(Iron.hmacWithPassword(null, null, 'data'), 'Empty password')
      await assertRejects(
        // @ts-expect-error testing cipher algorithm in hmacWithPassword
        Iron.hmacWithPassword(password, Iron.defaults.encryption, 'data'),
        'Unknown algorithm: aes-256-cbc',
      )
    })

    it('produces the same mac when used with buffer password', async () => {
      const data = 'Not so random'
      const key = Iron.randomBits(256)
      const digest = createHmac(Iron.defaults.integrity.algorithm, key).update(data).digest('base64url')
      const mac = await Iron.hmacWithPassword(key, Iron.defaults.integrity, data)
      assert.equal(mac.digest, digest)
    })
  })

  describe('seal()', () => {
    it('returns an error when password is missing', async () => {
      // @ts-expect-error testing null password
      await assertRejects(Iron.seal('data', null, Iron.defaults), 'Empty password')
    })

    it('returns an error when options are invalid', async () => {
      // @ts-expect-error testing null options
      await assertRejects(Iron.seal('data', password, null), 'Bad options')
      const options = Iron.clone(Iron.defaults)
      // @ts-expect-error testing empty integrity options
      options.integrity = {}
      await assertRejects(Iron.seal('data', password, options), 'Unknown algorithm: undefined')

      await assertRejects(Iron.seal('data', password, { ...Iron.defaults, ttl: Number.NaN }), 'Bad options: ttl')
      await assertRejects(Iron.seal('data', password, { ...Iron.defaults, ttl: -1 }), 'Bad options: ttl')
      await assertRejects(
        Iron.seal('data', password, { ...Iron.defaults, localtimeOffsetMsec: Infinity }),
        'Bad options: localtimeOffsetMsec',
      )
    })

    it('returns an error when password.id is invalid', async () => {
      await assertRejects(Iron.seal('data', { id: 'asd$', secret: 'asd' }, Iron.defaults), 'Invalid password id')
      await assertRejects(
        // @ts-expect-error testing non-string id
        Iron.seal('data', { id: 123, secret: password }, Iron.defaults),
        'Invalid password id',
      )
    })
  })

  describe('unseal()', () => {
    it('unseals @hapi/iron 7.0.1 reference tickets', async () => {
      const ticket =
        'Fe26.2**0cdd607945dd1dffb7da0b0bf5f1a7daa6218cbae14cac51dcbd91fb077aeb5b*aOZLCKLhCt0D5IU1qLTtYw*g0ilNDlQ3TsdFUqJCqAm9iL7Wa60H7eYcHL_5oP136TOJREkS3BzheDC1dlxz5oJ**05b8943049af490e913bbc3a2485bee2aaf7b823f4c41d0ff0b7c168371a3772*R8yscVdTBRMdsoVbdDiFmUL8zb-c3PQLGJn4Y8C-AqI'
      assert.deepEqual(await Iron.unseal(ticket, password, Iron.defaults), obj)

      const ctrTicket =
        'Fe26.2**63c87cc87254b834dbb13cc62abc8713d1da035a9b38f54e5d5795135e217167*TpIsHHn-7txnl14Or7-D6A*HFGMGpcTRPUBSTQobuo27KOZ76MhVWgOsjA5SkFoy3vyqaHuixbd**3c8c403569a744a39c58adfb81e654f6860cb01f145488313e1895276e719f52*d5J1jY3WxP61klQza6q7zTqiYpjWPwocqHmjtDcSeq0'
      const options = Iron.clone(Iron.defaults)
      options.encryption.algorithm = 'aes-128-ctr'
      assert.deepEqual(await Iron.unseal(ctrTicket, password, options), obj)

      const rawKey = Uint8Array.from({ length: 32 }, (_, i) => i)
      const rawTicket =
        'Fe26.2***1ZUiwehX6BUsEuWnFmBeow*5vzHbvrlwmeuaGLM8O-AyAaXDAHN5EPeR2nLcfZ5-gFFv7WfbjXrl-xoh0lsZ9OX***L1s_wTv3d6kL8cMOd2W3aQWJenc_cBtO_5Hq1xqdNKE'
      assert.deepEqual(await Iron.unseal(rawTicket, rawKey, Iron.defaults), obj)
    })

    it('returns an error when number of sealed components is wrong or input is not a string', async () => {
      const ticket =
        'x*Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Incorrect number of sealed components')
      // @ts-expect-error testing non-string ticket
      await assertRejects(Iron.unseal(123, password, Iron.defaults), 'Incorrect number of sealed components')
      await assertRejects(
        Iron.unseal('*'.repeat(100_000), password, Iron.defaults),
        'Incorrect number of sealed components',
      )
    })

    it('returns an error when password is missing or prototype-chain key id is used', async () => {
      const ticket =
        'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
      // @ts-expect-error testing null password
      await assertRejects(Iron.unseal(ticket, null, Iron.defaults), 'Empty password')

      const baseParts = ticket.split('*')
      for (const protoId of ['toString', 'constructor', 'valueOf', '__proto__']) {
        const mutated = [...baseParts]
        mutated[1] = protoId
        await assertRejects(
          Iron.unseal(mutated.join('*'), { default: password }, Iron.defaults),
          `Cannot find password: ${protoId}`,
        )
      }

      const inherited = Object.create({ k1: password }) as Iron.password.Hash
      const inheritedTicket = await Iron.seal(obj, { id: 'k1', secret: password }, Iron.defaults)
      await assertRejects(Iron.unseal(inheritedTicket, inherited, Iron.defaults), 'Cannot find password: k1')
    })

    it('returns an error when mac prefix is wrong', async () => {
      const ticket =
        'Fe27.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Wrong mac prefix')
    })

    it('returns an error when integrity check fails or HMAC/hmacSalt is malleable', async () => {
      const ticket =
        'Fe26.2**b3ad22402ccc60fa4d527f7d1c9ff2e37e9b2e5723e9e2ffba39a489e9849609*QKCeXLs6Rp7f4LL56V7hBg*OvZEoAq_nGOpA1zae-fAtl7VNCNdhZhCqo-hWFCBeWuTTpSupJ7LxQqzSQBRAcgw**72018a21d3fac5c1608a0f9e461de0fcf17b2befe97855978c17a793faa01db1*Qj53DFE3GZd5yigt-mVl9lnp0VUoSjh5a5jgDmod1EZ'
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Bad hmac value')

      // Non-canonical HMAC encodings (padding, whitespace, non-zero trailing bits) must be rejected
      const valid = await Iron.seal(obj, password, Iron.defaults)
      const parts = valid.split('*')
      const mac = parts[7]!
      await assertRejects(
        Iron.unseal(`${parts.slice(0, 7).join('*')}*${mac}=`, password, Iron.defaults),
        'Bad hmac value',
      )
      await assertRejects(
        Iron.unseal(`${parts.slice(0, 7).join('*')}* ${mac}`, password, Iron.defaults),
        'Bad hmac value',
      )
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
      const flippedLast = alphabet[alphabet.indexOf(mac.at(-1)!) ^ 1]!
      await assertRejects(
        Iron.unseal(`${parts.slice(0, 7).join('*')}*${mac.slice(0, -1)}${flippedLast}`, password, Iron.defaults),
        'Bad hmac value',
      )

      // Raw integrity keys must reject non-empty hmacSalt (field 6 is outside the MAC)
      const rawKey = Iron.randomBits(256)
      const rawSealed = await Iron.seal(obj, rawKey, Iron.defaults)
      const rawParts = rawSealed.split('*')
      rawParts[6] = 'injected-salt'
      await assertRejects(Iron.unseal(rawParts.join('*'), rawKey, Iron.defaults), 'Bad hmac value')
    })

    it('returns an error when decryption fails', async () => {
      const macBaseString =
        'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M??*'
      const options: Iron.GenerateKeyOptions<Iron.IntegrityAlgorithm> = Iron.clone(Iron.defaults).integrity
      options.salt = 'ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5'
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Invalid base64url string')
    })

    it('returns an error when iv base64 decoding fails', async () => {
      const macBaseString =
        'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw??*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M*'
      const options: Iron.GenerateKeyOptions<Iron.IntegrityAlgorithm> = Iron.clone(Iron.defaults).integrity
      options.salt = 'ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5'
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Invalid base64url string')
    })

    it('returns an error without leaking plaintext when decrypted object is invalid JSON', async () => {
      const badJson = '{secret_token_should_not_leak'
      const { encrypted, key } = await Iron.encrypt(password, Iron.defaults.encryption, badJson)
      const encryptedB64 = Buffer.from(encrypted).toString('base64url')
      const iv = Buffer.from(key.iv).toString('base64url')
      const macBaseString = `${Iron.macPrefix}**${key.salt}*${iv}*${encryptedB64}*`
      const mac = await Iron.hmacWithPassword(password, Iron.defaults.integrity, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assert.rejects(Iron.unseal(ticket, password, Iron.defaults), (err: unknown) => {
        assert.ok(err instanceof Error)
        assert.equal(err.message, 'Failed parsing sealed object JSON')
        assert.ok(!err.message.includes('secret_token_should_not_leak'))
        assert.ok(err.cause instanceof SyntaxError)
        return true
      })
    })

    it('rejects non-UTF-8 decrypted plaintext', async () => {
      const badUtf8 = new Uint8Array([0xff, 0xfe, 0x80])
      const { encrypted, key } = await Iron.encrypt(password, Iron.defaults.encryption, badUtf8)
      const encryptedB64 = Buffer.from(encrypted).toString('base64url')
      const iv = Buffer.from(key.iv).toString('base64url')
      const macBaseString = `${Iron.macPrefix}**${key.salt}*${iv}*${encryptedB64}*`
      const mac = await Iron.hmacWithPassword(password, Iron.defaults.integrity, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assert.rejects(Iron.unseal(ticket, password, { ...Iron.defaults, decode: (s) => s }), TypeError)
    })

    it('returns an error when expired or timestampSkewSec is invalid', async () => {
      const macBaseString =
        'Fe26.2**a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*nTsatb7AQE1t0uMXDx-2aw*uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*1380495854060'
      const options: Iron.GenerateKeyOptions<Iron.IntegrityAlgorithm> = Iron.clone(Iron.defaults).integrity
      options.salt = 'e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3'
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Expired seal')
      await assertRejects(
        Iron.unseal(ticket, password, { ...Iron.defaults, timestampSkewSec: Number.NaN }),
        'Bad options: timestampSkewSec',
      )
    })

    it('returns an error when expiration is invalid', async () => {
      const macBaseString =
        'Fe26.2**a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*nTsatb7AQE1t0uMXDx-2aw*uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*a'
      const options: Iron.GenerateKeyOptions<Iron.IntegrityAlgorithm> = Iron.clone(Iron.defaults).integrity
      options.salt = 'e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3'
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Invalid expiration')
    })
  })
})

async function assertRejects(promise: Promise<unknown>, expectedMessage: string | string[]): Promise<void> {
  const expected = typeof expectedMessage === 'string' ? [expectedMessage] : expectedMessage
  await assert.rejects(promise, (err: unknown) => {
    assert.ok(err instanceof Error, 'Rejected value is not an Error')
    assert.ok(
      expected.some((msg) => err.message.includes(msg)),
      `Error message "${err.message}" does not include any of expected messages: ${expected.join(', ')}`,
    )
    return true
  })
}
