// @ts-check
import assert from 'node:assert/strict'
import { createCipheriv, createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import { runInNewContext } from 'node:vm'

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
    // @ts-expect-error testing missing localtimeOffsetMsec
    delete options.localtimeOffsetMsec
    const sealed = await Iron.seal(obj, password, options)
    const options2 = Iron.clone(Iron.defaults)
    // @ts-expect-error testing missing localtimeOffsetMsec
    delete options2.localtimeOffsetMsec
    const unsealed = await Iron.unseal(sealed, { default: password }, options2)
    assert.deepEqual(unsealed, obj)
  })

  it('treats null options as unset', async () => {
    const options = { ...Iron.defaults, localtimeOffsetMsec: null, encode: null, decode: null }
    // @ts-expect-error testing null options
    const sealed = await Iron.seal(obj, password, options)
    // @ts-expect-error testing null options
    assert.deepEqual(await Iron.unseal(sealed, password, options), obj)
    // @ts-expect-error testing null iv
    const { key } = await Iron.encrypt(password, { ...Iron.defaults.encryption, iv: null }, 'data')
    assert.equal(key.iv.length, 16)
  })

  it('snapshots options before await', async () => {
    const options = Iron.clone(Iron.defaults)
    const mutate = () => {
      options.encryption.algorithm = 'aes-128-ctr'
      options.encryption.iterations = 2
    }
    const sealPromise = Iron.seal(obj, password, options)
    mutate()
    const sealed = await sealPromise
    Object.assign(options, Iron.clone(Iron.defaults))
    const unsealPromise = Iron.unseal(sealed, password, options)
    mutate()
    assert.deepEqual(await unsealPromise, obj)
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
    /** @type {unknown[]} */
    const cyclic = []
    cyclic[0] = cyclic
    const key = Iron.randomBits(128)
    await assertRejects(Iron.seal(cyclic, key, Iron.defaults), 'Data is not JSON serializable')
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

    const strKey = { id: '2', secret: undefined, encryption: password, integrity: password + '_integrity' }
    const sealed2 = await Iron.seal(obj, strKey, Iron.defaults)
    assert.deepEqual(await Iron.unseal(sealed2, { '2': strKey }, Iron.defaults), obj)
  })

  it('uses all bytes of a raw integrity key longer than 32 bytes', async () => {
    const key = { encryption: Iron.randomBits(256), integrity: Iron.randomBits(512) }
    const sealed = await Iron.seal(obj, key, Iron.defaults)
    assert.deepEqual(await Iron.unseal(sealed, { default: key }, Iron.defaults), obj)

    const digest = createHmac('sha256', key.integrity).update('data').digest('base64url')
    assert.equal((await Iron.hmacWithPassword(key.integrity, Iron.defaults.integrity, 'data')).digest, digest)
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

  describe('serialization', () => {
    it('enforces lossless JSON serialization', async () => {
      const sparse = [1, , 3]
      const withSymbol = { [Symbol('k')]: 1 }
      const withNonEnum = Object.defineProperty({}, 'a', { value: 1, enumerable: false })
      const arrayWithToJson = Object.assign(['original'], { toJSON: () => ['transformed'] })
      class ToJsonArray extends Array {
        toJSON() {
          return ['transformed']
        }
      }
      class NullProtoClass extends null {}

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
        sparse,
        withSymbol,
        withNonEnum,
        arrayWithToJson,
        new ToJsonArray(),
        Object.create(NullProtoClass.prototype),
        runInNewContext('new (class A {})()'),
        runInNewContext('Object.create({})'),
        [undefined],
      ]) {
        await assertRejects(Iron.seal(bad, password, Iron.defaults), 'Data is not JSON serializable')
      }

      const foreign = runInNewContext(
        '({ id: 7, roles: ["admin"], nullProto: Object.assign(Object.create(null), { k: 1 }) })',
      )
      assert.deepEqual(await Iron.unseal(await Iron.seal(foreign, password, Iron.defaults), password, Iron.defaults), {
        id: 7,
        roles: ['admin'],
        nullProto: { k: 1 },
      })

      const shared = { x: 1 }
      const nullProto = Object.assign(Object.create(null), { k: 'v' })
      const valid = { a: shared, b: shared, c: nullProto, d: undefined, e: -0 }
      const sealed = await Iron.seal(valid, password, Iron.defaults)
      assert.deepEqual(await Iron.unseal(sealed, password, Iron.defaults), {
        a: { x: 1 },
        b: { x: 1 },
        c: { k: 'v' },
        e: 0,
      })

      let reads = 0
      const tracked = {
        get a() {
          return ++reads
        },
      }
      assert.deepEqual(await Iron.unseal(await Iron.seal(tracked, password, Iron.defaults), password, Iron.defaults), {
        a: 1,
      })
      assert.equal(reads, 1)

      // An Array subclass, such as the rows of postgres.js, and a regex match are written as plain JSON arrays.
      class SubArray extends Array {}
      const subData = { sub: SubArray.from([1, 2]), match: 'abc'.match(/b/) }
      assert.deepEqual(await Iron.unseal(await Iron.seal(subData, password, Iron.defaults), password, Iron.defaults), {
        sub: [1, 2],
        match: ['b'],
      })
    })

    it('emits JSON.rawJSON() values verbatim while keeping ordinary rawJSON objects intact', async () => {
      const literal = { rawJSON: '42' }
      const nullProtoLiteral = Object.assign(Object.create(null), { rawJSON: '42' })
      assert.deepEqual(await Iron.unseal(await Iron.seal(literal, password, Iron.defaults), password, Iron.defaults), {
        rawJSON: '42',
      })
      assert.deepEqual(
        await Iron.unseal(await Iron.seal(nullProtoLiteral, password, Iron.defaults), password, Iron.defaults),
        { rawJSON: '42' },
      )

      const rawJSON = /** @type {{ rawJSON?: (text: string) => unknown }} */ (JSON).rawJSON
      if (typeof rawJSON === 'function') {
        const num = rawJSON('42')
        const flag = rawJSON('false')
        assert.equal(await Iron.unseal(await Iron.seal(num, password, Iron.defaults), password, Iron.defaults), 42)
        assert.deepEqual(
          await Iron.unseal(
            await Iron.seal({ userId: num, active: flag, arr: [num, flag], literal }, password, Iron.defaults),
            password,
            Iron.defaults,
          ),
          { userId: 42, active: false, arr: [42, false], literal: { rawJSON: '42' } },
        )
        await assertRejects(
          Iron.seal({ bad: rawJSON('"a\ud800"') }, password, Iron.defaults),
          'Data is not JSON serializable',
        )
      }
    })

    it('uses custom encode and decode functions', async () => {
      const encode = (/** @type {unknown} */ data) => `v1:${JSON.stringify(data)}`
      const decode = (/** @type {string} */ text) => ({ text })
      const sealed = await Iron.seal(new Date(0), password, { ...Iron.defaults, encode })
      assert.deepEqual(await Iron.unseal(sealed, password, { ...Iron.defaults, decode }), {
        text: 'v1:"1970-01-01T00:00:00.000Z"',
      })
      // @ts-expect-error testing non-function encode
      await assertRejects(Iron.seal(obj, password, { ...Iron.defaults, encode: 'json' }), 'Bad options: encode')
      // @ts-expect-error testing non-function decode
      await assertRejects(Iron.unseal(sealed, password, { ...Iron.defaults, decode: 'json' }), 'Bad options: decode')
      for (const badReturn of [Uint8Array.of(0x81, 0xa1, 0x61, 1), undefined, 123]) {
        await assertRejects(
          // @ts-expect-error testing non-string encode return value
          Iron.seal(obj, password, { ...Iron.defaults, encode: () => badReturn }),
          'Encoded value must be a string',
        )
      }
      await assertRejects(
        Iron.seal(obj, password, { ...Iron.defaults, encode: () => '"a\ud800"' }),
        'Encoded value must be a well-formed string',
      )
    })
  })

  describe('encoding', () => {
    it('matches pure-JS base64url and hex fallbacks when native Uint8Array helpers are absent', async () => {
      const proto = Uint8Array.prototype
      const toBase64 = Object.getOwnPropertyDescriptor(proto, 'toBase64')
      const toHex = Object.getOwnPropertyDescriptor(proto, 'toHex')
      const fromBase64 = Object.getOwnPropertyDescriptor(Uint8Array, 'fromBase64')
      const hide = { value: undefined, configurable: true, writable: true }
      if (toBase64) Object.defineProperty(proto, 'toBase64', hide)
      if (toHex) Object.defineProperty(proto, 'toHex', hide)
      if (fromBase64) Object.defineProperty(Uint8Array, 'fromBase64', hide)
      try {
        const large = { data: 'a'.repeat(200) }
        const sealed = await Iron.seal(large, password, Iron.defaults)
        assert.deepEqual(await Iron.unseal(sealed, password, Iron.defaults), large)
      } finally {
        if (toBase64) Object.defineProperty(proto, 'toBase64', toBase64)
        if (toHex) Object.defineProperty(proto, 'toHex', toHex)
        if (fromBase64) Object.defineProperty(Uint8Array, 'fromBase64', fromBase64)
      }

      // A ciphertext of more than 96 characters goes to the native decoder, which has to reject these as well.
      const large = { data: 'b'.repeat(200) }
      const sealed = await Iron.seal(large, password, Iron.defaults)
      assert.deepEqual(await Iron.unseal(sealed, password, Iron.defaults), large)
      const parts = sealed.split('*')
      const ct = parts[4]
      assert.ok(ct && ct.length > 96)
      for (const bad of ['=', ' ', '\n', '+', '/', '.']) {
        const mutated = [...parts]
        mutated[4] = `${ct.slice(0, -1)}${bad}`
        const macBase = mutated.slice(0, 6).join('*')
        const mac = await Iron.hmacWithPassword(password, Iron.defaults.integrity, macBase)
        await assertRejects(
          Iron.unseal(`${macBase}*${mac.salt}*${mac.digest}`, password, Iron.defaults),
          'Invalid base64url string',
        )
      }
    })
  })

  describe('randomBits', () => {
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

  describe('generateKey', () => {
    it('returns an error when password is missing', async () => {
      // @ts-expect-error testing missing password and options
      await assertRejects(Iron.generateKey(null, null), 'Empty password')
    })

    it('returns an error when password is too short', async () => {
      await assertRejects(
        Iron.generateKey('password', Iron.defaults.encryption),
        'Password string too short (min 32 characters required)',
      )
      await assertRejects(
        Iron.generateKey('x'.repeat(31), Iron.defaults.encryption),
        'Password string too short (min 32 characters required)',
      )
    })

    it('returns an error when options are missing', async () => {
      // @ts-expect-error testing null options
      await assertRejects(Iron.generateKey(password, null), 'Bad options')
      // @ts-expect-error testing non-object options
      await assertRejects(Iron.generateKey(password, 'abc'), 'Bad options')
    })

    it('returns an error when an unknown or prototype algorithm is specified', async () => {
      // @ts-expect-error testing unknown algorithm
      await assertRejects(Iron.generateKey(password, { algorithm: 'unknown' }), 'Unknown algorithm: unknown')
      // @ts-expect-error testing prototype algorithm name
      await assertRejects(Iron.generateKey(password, { algorithm: 'toString' }), 'Unknown algorithm: toString')
    })

    it('returns an error when no salt and no salt bits are provided', async () => {
      /** @type {Iron.GenerateKeyOptions<'sha256'>} */
      const options = { algorithm: 'sha256', iterations: 2, minPasswordlength: 32 }
      await assertRejects(Iron.generateKey(password, options), 'Missing salt and saltBits options')
    })

    it('returns an error when invalid salt bits are provided', async () => {
      /** @type {Iron.GenerateKeyOptions<'sha256'>} */
      const options = { saltBits: 999_999_999_999_999, algorithm: 'sha256', iterations: 2, minPasswordlength: 32 }
      await assertRejects(Iron.generateKey(password, options), [
        'Invalid typed array length',
        'Array buffer allocation failed',
        'length too large',
        'Out of memory',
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

  describe('encrypt', () => {
    it('returns an error when password is missing or algorithm is not a cipher', async () => {
      // @ts-expect-error testing missing password and options
      await assertRejects(Iron.encrypt(null, null, 'data'), 'Empty password')
      // @ts-expect-error testing integrity options passed to encrypt
      await assertRejects(Iron.encrypt(password, Iron.defaults.integrity, 'data'), 'Unknown algorithm: sha256')
    })

    it('increments the full 128-bit aes-128-ctr counter block', async () => {
      const key = new Uint8Array(16).fill(7)
      const iv = new Uint8Array(16).fill(0xff, 8)
      const data = new Uint8Array(48).fill(1)
      const cipher = createCipheriv('aes-128-ctr', key, iv)
      const expected = Buffer.concat([cipher.update(data), cipher.final()]).toString('hex')
      const options = { ...Iron.defaults.encryption, algorithm: /** @type {const} */ ('aes-128-ctr'), iv }
      const { encrypted } = await Iron.encrypt(key, options, data)
      assert.equal(Buffer.from(encrypted).toString('hex'), expected)
    })

    it('snapshots data and algorithm before awaiting in encrypt and decrypt', async () => {
      const plain = new Uint8Array([65])
      const encOpts = { ...Iron.defaults.encryption }
      const encPromise = Iron.encrypt(password, encOpts, plain)
      plain[0] = 66
      encOpts.algorithm = 'aes-128-ctr'
      const { encrypted, key } = await encPromise

      const ct = new Uint8Array(encrypted)
      const decOpts = { ...Iron.defaults.encryption, salt: key.salt, iv: key.iv }
      const decPromise = Iron.decrypt(password, decOpts, ct)
      ct.fill(0)
      decOpts.algorithm = 'aes-128-ctr'
      assert.equal(await decPromise, 'A')
    })
  })

  describe('decrypt', () => {
    it('replaces invalid UTF-8 bytes with U+FFFD', async () => {
      const { encrypted, key } = await Iron.encrypt(password, Iron.defaults.encryption, new Uint8Array([0xff, 0x41]))
      const options = { ...Iron.defaults.encryption, salt: key.salt, iv: key.iv }
      assert.equal(await Iron.decrypt(password, options, encrypted), '\ufffdA')
    })

    it('preserves a leading U+FEFF (BOM)', async () => {
      const bomText = '\ufeffadmin'
      const { encrypted, key } = await Iron.encrypt(password, Iron.defaults.encryption, bomText)
      const options = { ...Iron.defaults.encryption, salt: key.salt, iv: key.iv }
      assert.equal(await Iron.decrypt(password, options, encrypted), bomText)
    })

    it('returns an error when password is missing or algorithm is not a cipher', async () => {
      // @ts-expect-error testing missing password and options
      await assertRejects(Iron.decrypt(null, null, 'data'), 'Empty password')
      // @ts-expect-error testing integrity options passed to decrypt
      await assertRejects(Iron.decrypt(password, Iron.defaults.integrity, 'data'), 'Unknown algorithm: sha256')
      await assertRejects(
        Iron.decrypt(password, { ...Iron.defaults.encryption, salt: 'ab'.repeat(32) }, new Uint8Array(16)),
        'Missing iv',
      )
      await assertRejects(
        Iron.decrypt(password, { ...Iron.defaults.encryption, iv: Iron.randomBits(128) }, new Uint8Array(16)),
        'Missing salt',
      )
      await assertRejects(
        Iron.decrypt(password, { ...Iron.defaults.encryption, iv: Iron.randomBits(128), salt: '' }, new Uint8Array(16)),
        'Missing salt',
      )
      await assertRejects(
        Iron.encrypt(password, Iron.defaults.encryption, 'a\ud800'),
        'Data must be a well-formed string',
      )
    })
  })

  describe('hmacWithPassword', () => {
    it('returns an error when password is missing or algorithm is not a MAC', async () => {
      // @ts-expect-error testing missing password and options
      await assertRejects(Iron.hmacWithPassword(null, null, 'data'), 'Empty password')
      await assertRejects(
        // @ts-expect-error testing encryption options passed to hmacWithPassword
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

    it('rejects strings with unpaired surrogates', async () => {
      await assert.rejects(
        Iron.hmacWithPassword(password, Iron.defaults.integrity, 'a\ud800'),
        new TypeError('Data must be a well-formed string'),
      )
      await assert.rejects(
        Iron.hmacWithPassword(password, Iron.defaults.integrity, 'a\udfff'),
        new TypeError('Data must be a well-formed string'),
      )
    })

    it('encodes cross-realm ArrayBuffer MAC results', async () => {
      const origSign = crypto.subtle.sign.bind(crypto.subtle)
      /** @type {typeof crypto.subtle.sign} */
      const crossRealmSign = async (...args) => {
        const res = await origSign(...args)
        return runInNewContext('new Uint8Array(bytes).buffer', { bytes: new Uint8Array(res) })
      }
      const desc = Object.getOwnPropertyDescriptor(crypto.subtle, 'sign')
      Object.defineProperty(crypto.subtle, 'sign', { value: crossRealmSign, configurable: true, writable: true })
      try {
        const key = Iron.randomBits(256)
        const expected = createHmac('sha256', key).update('hello').digest('base64url')
        const mac = await Iron.hmacWithPassword(key, Iron.defaults.integrity, 'hello')
        assert.equal(mac.digest, expected)
        const sealed = await Iron.seal(obj, key, Iron.defaults)
        assert.equal(sealed.split('*')[7]?.length, 43)
        assert.deepEqual(await Iron.unseal(sealed, key, Iron.defaults), obj)
      } finally {
        if (desc) Object.defineProperty(crypto.subtle, 'sign', desc)
        else delete (/** @type {any} */ (crypto.subtle).sign)
      }
    })
  })

  describe('seal', () => {
    it('returns an error when password is missing', async () => {
      // @ts-expect-error testing missing password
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
      await assertRejects(Iron.seal('data', password, { ...Iron.defaults, ttl: 1e21 }), 'Bad options: ttl')
      await assertRejects(Iron.seal('data', password, { ...Iron.defaults, ttl: Number.MAX_VALUE }), 'Bad options: ttl')
      await assertRejects(
        Iron.seal('data', password, { ...Iron.defaults, localtimeOffsetMsec: Infinity }),
        'Bad options: localtimeOffsetMsec',
      )
    })

    it('accepts fractional, negative, very large, and missing ttl values', async () => {
      for (const ttl of [16.1 * 1000, 1000.5, -1000, Number.MAX_SAFE_INTEGER * 1000, undefined]) {
        // @ts-expect-error testing missing ttl
        const sealed = await Iron.seal(obj, password, { ...Iron.defaults, ttl })
        assert.deepEqual(await Iron.unseal(sealed, password, Iron.defaults), obj)
      }
    })

    it('writes id, salt length, fresh salts/iv, and expiration into tickets', async () => {
      const options = Iron.clone(Iron.defaults)
      options.encryption.saltBits = 12
      options.integrity.saltBits = 128
      options.ttl = 5000
      options.localtimeOffsetMsec = 86_400_000
      const before = Date.now()
      const first = (await Iron.seal(obj, { id: 'k1', secret: password }, options)).split('*')
      const after = Date.now()
      assert.equal(first[1], 'k1')
      assert.equal(first[2]?.length, 4)
      assert.equal(first[6]?.length, 32)
      const issuedAt = Number(first[5]) - 86_405_000
      assert.ok(issuedAt >= before && issuedAt <= after)

      const second = (await Iron.seal(obj, { id: 'k1', secret: password }, options)).split('*')
      for (const i of [3, 6]) assert.notEqual(first[i], second[i])

      const defaultFirst = (await Iron.seal(obj, password, Iron.defaults)).split('*')
      const defaultSecond = (await Iron.seal(obj, password, Iron.defaults)).split('*')
      assert.notEqual(defaultFirst[2], defaultSecond[2])
    })

    it('ignores iv and salt properties passed on step options', async () => {
      const staticIv = new Uint8Array(16).fill(1)
      const options = {
        ...Iron.defaults,
        encryption: { ...Iron.defaults.encryption, iv: staticIv, salt: 'deadbeef' },
        integrity: { ...Iron.defaults.integrity, salt: 'cafebabe' },
      }
      const first = (await Iron.seal(obj, password, options)).split('*')
      const second = (await Iron.seal(obj, password, options)).split('*')
      assert.notEqual(first[2], 'deadbeef')
      assert.notEqual(first[6], 'cafebabe')
      for (const i of [2, 3, 6]) assert.notEqual(first[i], second[i])
      assert.deepEqual(await Iron.unseal(first.join('*'), password, options), obj)
    })

    it('ignores inherited Object.prototype salt and iv during seal', async () => {
      // oxlint-disable-next-line no-extend-native
      Object.defineProperty(Object.prototype, 'salt', {
        value: 'ab'.repeat(32),
        configurable: true,
        writable: true,
        enumerable: false,
      })
      // oxlint-disable-next-line no-extend-native
      Object.defineProperty(Object.prototype, 'iv', {
        value: new Uint8Array(16),
        configurable: true,
        writable: true,
        enumerable: false,
      })
      try {
        const a = (await Iron.seal(obj, password, Iron.defaults)).split('*')
        const b = (await Iron.seal(obj, password, Iron.defaults)).split('*')
        assert.notEqual(a[2], b[2])
        assert.notEqual(a[3], b[3])
        assert.notEqual(a[6], b[6])
      } finally {
        delete (/** @type {Record<string, unknown>} */ (Object.prototype).salt)
        delete (/** @type {Record<string, unknown>} */ (Object.prototype).iv)
      }
    })

    it('returns an error when password.id is invalid', async () => {
      await assertRejects(Iron.seal('data', { id: 'asd$', secret: 'asd' }, Iron.defaults), 'Invalid password id')
      // @ts-expect-error testing non-string password id
      await assertRejects(Iron.seal('data', { id: 123, secret: password }, Iron.defaults), 'Invalid password id')
    })
  })

  describe('unseal', () => {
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

    it('unseals tickets sealed by iron-webcrypto 2.0.0', async () => {
      const idTtlTicket =
        'Fe26.2*k1*6b999b33c7b55d9fe3d28b9ef37005ff26010c6e07517887f8282cd714bf301c*vzloxTN88oW85vxik9eQ0g*SwySX92hM4pgLpsvHoHjXmMXaKkwUEpFtC6DSExf-ztNIA34oypaakfRlVl01po4*4102444800000*efd26f5dbaf2e90800d5f0fd983c10319b09d7d6c99b5bfbb20e0f8f656774eb*cdrFG8fzZ-nto9wR8HJDTYyeCr57ZLZz7rW0W8r8qI0'
      assert.deepEqual(await Iron.unseal(idTtlTicket, { k1: password }, Iron.defaults), obj)

      const splitTicket =
        'Fe26.2*k2*a0a9f0a2e36efe865efc14cf63efbe4826677938846daa00c216a8f3b38b8362*DZef1A-EGzFjDDVygtuMRA*-T7JTFJuv12cSMvZHduADz1mnAuBP8tHn9jmdqGm9h6goeSOwJhQntEFQvn4iNsm**3757be09b3b341a003e4f6201fdee2f8b15ee20b9b34f8f8484ceb662012a8a0*ompYpG-bZIItCwededyezpaeB43Bx9G6ZjV5XZoUfUM'
      const split = { encryption: password, integrity: password + '_integrity' }
      assert.deepEqual(await Iron.unseal(splitTicket, { k2: split }, Iron.defaults), obj)

      const iterationsTicket =
        'Fe26.2**fc2ea16628a917eca727ca0a12e731954f21ffa8c8176259c8fc7cda6d1ee436*CHekCWj3okV4jiltAdgeFg*mxIpD5uyl1S9y1QgATvRlE3QG6wpTQO9gSA2m6ON9pwsd4KvblMFSR13vv9j26De**14940b0a72878a9400dc40e1abcd270b3f43ae1974d6621514af428bbb515c13*UlQmVOCPDH_c2H1QU9pZY88kk4dM9uR0V1xmhqWbBFM'
      const iterations = Iron.clone(Iron.defaults)
      iterations.encryption.iterations = 3
      iterations.integrity.iterations = 2
      assert.deepEqual(await Iron.unseal(iterationsTicket, password, iterations), obj)

      const ctrTicket =
        'Fe26.2**3de230ac2a25388ee7b31ff70e70a6ce49f94613fbb24ac3261466e4d999dd18*VEykPuKp8pHULQ-mVvgFJw*21Xvl_QdUfiVktORNolygXbSBXf_PBxDErF-0n5zOXZmB7rhZqnb**5b0f2add4f8e0cfd69555778fe7851ef61192f40e94c36e39cb1aa15b310adc2*etQbDIQaVmI2tpiCjn4vx53B_2dh0vf_CMaq7nyfyzw'
      const ctr = Iron.clone(Iron.defaults)
      ctr.encryption.algorithm = 'aes-128-ctr'
      assert.deepEqual(await Iron.unseal(ctrTicket, password, ctr), obj)

      const rawTicket =
        'Fe26.2***tyg187qlzQUyDS2GFheBFg*4fTMkynGmlNCuDrcWEHwS60uu-tjeBxhXgnyT4Y1A8ouaGGtnglPZq4K3NKVFsEB***ge1AoRN0gZYw_iemOIetYbUuIE6WvuHgZC0FZAkF54w'
      const raw = {
        encryption: Uint8Array.from({ length: 32 }, (_, i) => i),
        integrity: Uint8Array.from({ length: 32 }, (_, i) => i + 32),
      }
      assert.deepEqual(await Iron.unseal(rawTicket, { default: raw }, Iron.defaults), obj)
    })

    it('returns an error when any component after the prefix is modified', async () => {
      const parts = (await Iron.seal(obj, password, Iron.defaults)).split('*')
      const flip = (/** @type {string} */ text) => (text[5] === 'a' ? 'b' : 'a')
      for (const i of [1, 2, 3, 4, 5, 6, 7]) {
        const part = parts[i]
        assert.ok(part !== undefined)
        const changed = i === 1 ? 'k1' : i === 5 ? '4102444800000' : part.slice(0, 5) + flip(part) + part.slice(6)
        await assertRejects(Iron.unseal(parts.with(i, changed).join('*'), password, Iron.defaults), 'Bad hmac value')
      }
    })

    it('returns an error when number of sealed components is wrong or input is not a string', async () => {
      const ticket =
        'x*Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Incorrect number of sealed components')
      // @ts-expect-error testing non-string sealed input
      await assertRejects(Iron.unseal(123, password, Iron.defaults), 'Incorrect number of sealed components')
      await assertRejects(
        Iron.unseal('*'.repeat(100_000), password, Iron.defaults),
        'Incorrect number of sealed components',
      )
    })

    it('returns an error when password is missing or prototype-chain key id is used', async () => {
      const ticket =
        'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
      // @ts-expect-error testing missing password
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

      const inherited = Object.create({ k1: password })
      const inheritedTicket = await Iron.seal(obj, { id: 'k1', secret: password }, Iron.defaults)
      await assertRejects(Iron.unseal(inheritedTicket, inherited, Iron.defaults), 'Cannot find password: k1')

      const badIdParts = [...baseParts]
      badIdParts[1] = 'x\nFAKE LOG \u001b[2K<b>'
      await assert.rejects(Iron.unseal(badIdParts.join('*'), { default: password }, Iron.defaults), (err) => {
        assert.ok(err instanceof Error)
        assert.equal(err.message, 'Cannot find password: [invalid]')
        return true
      })

      const longIdParts = [...baseParts]
      longIdParts[1] = 'a'.repeat(1000)
      await assert.rejects(Iron.unseal(longIdParts.join('*'), { default: password }, Iron.defaults), (err) => {
        assert.ok(err instanceof Error)
        assert.equal(err.message, `Cannot find password: ${'a'.repeat(64)}...`)
        return true
      })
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

      const valid = await Iron.seal(obj, password, Iron.defaults)
      const parts = valid.split('*')
      const mac = parts[7]
      assert.ok(mac)
      await assertRejects(
        Iron.unseal(`${parts.slice(0, 7).join('*')}*${mac}=`, password, Iron.defaults),
        'Bad hmac value',
      )
      await assertRejects(
        Iron.unseal(`${parts.slice(0, 7).join('*')}* ${mac}`, password, Iron.defaults),
        'Bad hmac value',
      )
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
      const lastChar = mac.at(-1)
      assert.ok(lastChar)
      const flippedLast = alphabet[alphabet.indexOf(lastChar) ^ 1]
      await assertRejects(
        Iron.unseal(`${parts.slice(0, 7).join('*')}*${mac.slice(0, -1)}${flippedLast}`, password, Iron.defaults),
        'Bad hmac value',
      )

      const rawKey = Iron.randomBits(256)
      const rawSealed = await Iron.seal(obj, rawKey, Iron.defaults)
      const rawParts = rawSealed.split('*')
      rawParts[6] = 'injected-salt'
      await assertRejects(Iron.unseal(rawParts.join('*'), rawKey, Iron.defaults), 'Bad hmac value')
    })

    it('returns an error when decryption fails', async () => {
      const macBaseString =
        'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M??*'
      const options = {
        ...Iron.defaults.integrity,
        salt: 'ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5',
      }
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Invalid base64url string')
    })

    it('returns an error when iv base64 decoding fails', async () => {
      const macBaseString =
        'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw??*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M*'
      const options = {
        ...Iron.defaults.integrity,
        salt: 'ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5',
      }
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
      await assert.rejects(Iron.unseal(ticket, password, Iron.defaults), (err) => {
        assert.ok(err instanceof Error)
        assert.equal(err.message, 'Failed parsing sealed object JSON')
        assert.ok(!err.message.includes('secret_token_should_not_leak'))
        assert.ok(err.cause instanceof SyntaxError)
        return true
      })
    })

    it('preserves a leading U+FEFF (BOM) on unseal', async () => {
      const bomText = '\ufeffadmin'
      const sealed = await Iron.seal(bomText, password, { ...Iron.defaults, encode: (s) => String(s) })
      assert.equal(await Iron.unseal(sealed, password, { ...Iron.defaults, decode: (s) => s }), bomText)

      const bomJson = await Iron.seal('\ufeff{"a":1}', password, { ...Iron.defaults, encode: (s) => String(s) })
      await assertRejects(Iron.unseal(bomJson, password, Iron.defaults), 'Failed parsing sealed object JSON')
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
      const options = {
        ...Iron.defaults.integrity,
        salt: 'e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3',
      }
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Expired seal')
      await assertRejects(
        Iron.unseal(ticket, password, { ...Iron.defaults, timestampSkewSec: Number.NaN }),
        'Bad options: timestampSkewSec',
      )
    })

    it('uses 60 seconds of skew and no minimum password length when they are missing', async () => {
      const options = Iron.clone(Iron.defaults)
      // @ts-expect-error testing missing timestampSkewSec
      delete options.timestampSkewSec
      // @ts-expect-error testing missing minPasswordlength
      delete options.encryption.minPasswordlength
      // @ts-expect-error testing missing minPasswordlength
      delete options.integrity.minPasswordlength
      assert.deepEqual(await Iron.unseal(await Iron.seal(obj, 'short', options), 'short', options), obj)

      const withinSkew = await Iron.seal(obj, password, { ...Iron.defaults, ttl: 1000, localtimeOffsetMsec: -31_000 })
      assert.deepEqual(await Iron.unseal(withinSkew, password, options), obj)

      const expired = await Iron.seal(obj, password, { ...Iron.defaults, ttl: 1000, localtimeOffsetMsec: -91_000 })
      await assertRejects(Iron.unseal(expired, password, options), 'Expired seal')
    })

    it('expires a ticket exactly at the end of the clock skew', async () => {
      const sealed = await Iron.seal(obj, password, { ...Iron.defaults, ttl: 1000 })
      const late = (/** @type {number} */ ms) => ({ ...Iron.defaults, timestampSkewSec: 90, localtimeOffsetMsec: ms })
      assert.deepEqual(await Iron.unseal(sealed, password, late(70_000)), obj)
      await assertRejects(Iron.unseal(sealed, password, late(91_000)), 'Expired seal')

      // An offset this large swallows `Date.now()`, so the clock reads exactly the expiration.
      const now = 2 ** 100
      const { encrypted, key } = await Iron.encrypt(password, Iron.defaults.encryption, '1')
      const iv = Buffer.from(key.iv).toString('base64url')
      const macBaseString = `${Iron.macPrefix}**${key.salt}*${iv}*${Buffer.from(encrypted).toString('base64url')}*${BigInt(now)}`
      const mac = await Iron.hmacWithPassword(password, Iron.defaults.integrity, macBaseString)
      const options = { ...Iron.defaults, timestampSkewSec: 0, localtimeOffsetMsec: now }
      await assertRejects(Iron.unseal(`${macBaseString}*${mac.salt}*${mac.digest}`, password, options), 'Expired seal')
    })

    it('returns an error when expiration is invalid', async () => {
      const macBaseString =
        'Fe26.2**a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*nTsatb7AQE1t0uMXDx-2aw*uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*a'
      const options = {
        ...Iron.defaults.integrity,
        salt: 'e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3',
      }
      const mac = await Iron.hmacWithPassword(password, options, macBaseString)
      const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
      await assertRejects(Iron.unseal(ticket, password, Iron.defaults), 'Invalid expiration')
    })

    it('accepts a Proxy with a string-only get trap as key map', async () => {
      const sealed = await Iron.seal(obj, { id: 'k', secret: password }, Iron.defaults)
      const proxyMap = new Proxy(
        { k: password },
        {
          get(target, prop, receiver) {
            if (typeof prop !== 'string') throw new TypeError('string keys only')
            return Reflect.get(target, prop, receiver)
          },
        },
      )
      assert.deepEqual(await Iron.unseal(sealed, proxyMap, Iron.defaults), obj)
    })
  })
})

describe('cross-realm Uint8Array keys', () => {
  it('accepts Uint8Array secrets, iv, and data from another realm', async () => {
    const rawKey = runInNewContext('new Uint8Array(32).fill(7)')
    const sealed = await Iron.seal({ ok: true }, { id: 'f', secret: rawKey }, Iron.defaults)
    assert.deepEqual(await Iron.unseal(sealed, { f: { secret: rawKey } }, Iron.defaults), { ok: true })

    const directSealed = await Iron.seal({ ok: true }, rawKey, Iron.defaults)
    assert.deepEqual(await Iron.unseal(directSealed, rawKey, Iron.defaults), { ok: true })

    const iv = runInNewContext('new Uint8Array(16).fill(3)')
    const foreignPlain = runInNewContext('Uint8Array.from([104, 105])')
    const { encrypted, key } = await Iron.encrypt(rawKey, { ...Iron.defaults.encryption, iv }, foreignPlain)
    const foreignCt = runInNewContext('Uint8Array.from(bytes)', { bytes: Array.from(encrypted) })
    assert.equal(await Iron.decrypt(rawKey, { ...Iron.defaults.encryption, iv: key.iv }, foreignCt), 'hi')

    const foreignAb = runInNewContext('new ArrayBuffer(32)')
    await assertRejects(Iron.seal({ ok: true }, foreignAb, Iron.defaults), 'Empty password')
  })
})

/**
 * @param {Promise<unknown>} promise
 * @param {string | string[]} expectedMessage
 */
async function assertRejects(promise, expectedMessage) {
  const expected = typeof expectedMessage === 'string' ? [expectedMessage] : expectedMessage
  await assert.rejects(promise, (err) => {
    assert.ok(err instanceof Error, 'Rejected value is not an Error')
    assert.ok(
      expected.some((msg) => err.message.includes(msg)),
      `Error message "${err.message}" does not include any of expected messages: ${expected.join(', ')}`,
    )
    return true
  })
}
