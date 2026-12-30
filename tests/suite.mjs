// @ts-check
/**
 * @typedef {typeof import('iron-webcrypto')} IronModule
 * @typedef {Parameters<IronModule['randomBits']>[0]} WebCryptoLike
 * @typedef {typeof import('node:assert/strict')} AssertLike
 * @typedef {typeof import('node:crypto').createHmac} CreateHmacLike
 * @typedef {{
 *   describe: (name: string, fn: () => void) => unknown
 *   it: (name: string, fn: () => void | Promise<void>) => unknown
 *   assert: AssertLike
 *   createHmac: CreateHmacLike
 *   label?: string
 * }} TestHarness
 */

/**
 * @param {AssertLike} assert
 * @param {Promise<unknown>} promise
 * @param {string | string[]} expectedMessage
 */
async function assertRejects(assert, promise, expectedMessage) {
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

/**
 * Calls `fn` with the `localtimeOffsetMsec` that makes the local clock read `now`.
 * @template T
 * @param {number} now
 * @param {(localtimeOffsetMsec: number) => Promise<T>} fn
 * @returns {Promise<T>}
 */
async function atTime(now, fn) {
  for (;;) {
    const start = Date.now()
    const result = fn(now - start)
    if (Date.now() === start) return result
    await result.catch(() => {})
  }
}

/**
 * @param {IronModule} Iron
 * @param {WebCryptoLike} webCrypto
 * @param {TestHarness} harness
 */
export function registerTests(Iron, webCrypto, harness) {
  /** @type {AssertLike} */
  const assert = harness.assert
  const { describe, it, createHmac, label = 'Iron' } = harness
  /**
   * @param {Promise<unknown>} promise
   * @param {string | string[]} expectedMessage
   */
  const checkRejects = (promise, expectedMessage) => assertRejects(assert, promise, expectedMessage)
  describe(label, () => {
    const obj = { a: 1, b: 2, c: [3, 4, 5], d: { e: 'f' } }
    const password = 'some_not_random_password_that_is_also_long_enough'

    it('turns object into a ticket then parses the ticket successfully', async () => {
      const sealed = await Iron.seal(webCrypto, obj, password, Iron.defaults)
      const unsealed = await Iron.unseal(webCrypto, sealed, { default: password }, Iron.defaults)
      assert.deepEqual(unsealed, obj)
    })

    it('seals and unseals object with expiration', async () => {
      const options = Iron.clone(Iron.defaults)
      options.ttl = 200
      const sealed = await Iron.seal(webCrypto, obj, password, options)
      const unsealed = await Iron.unseal(webCrypto, sealed, { default: password }, Iron.defaults)
      assert.deepEqual(unsealed, obj)
    })

    it('seals and unseals object with expiration and time offset', async () => {
      const options = Iron.clone(Iron.defaults)
      options.ttl = 200
      options.localtimeOffsetMsec = -100_000
      const sealed = await Iron.seal(webCrypto, obj, password, options)
      const options2 = Iron.clone(Iron.defaults)
      options2.localtimeOffsetMsec = -100_000
      const unsealed = await Iron.unseal(webCrypto, sealed, { default: password }, options2)
      assert.deepEqual(unsealed, obj)
    })

    it('seals and unseals object with fractional localtimeOffsetMsec', async () => {
      const options = Iron.clone(Iron.defaults)
      options.ttl = 60_000
      options.localtimeOffsetMsec = 100.5
      const sealed = await Iron.seal(webCrypto, obj, password, options)
      assert.deepEqual(await Iron.unseal(webCrypto, sealed, password, options), obj)
    })

    it('seals and unseals object without time offset', async () => {
      const options = Iron.clone(Iron.defaults)
      options.ttl = 200
      // @ts-expect-error testing missing localtimeOffsetMsec
      delete options.localtimeOffsetMsec
      const sealed = await Iron.seal(webCrypto, obj, password, options)
      const options2 = Iron.clone(Iron.defaults)
      // @ts-expect-error testing missing localtimeOffsetMsec
      delete options2.localtimeOffsetMsec
      const unsealed = await Iron.unseal(webCrypto, sealed, { default: password }, options2)
      assert.deepEqual(unsealed, obj)

      const nullOffset = { ...Iron.defaults, ttl: 200, localtimeOffsetMsec: null }
      // @ts-expect-error testing null localtimeOffsetMsec
      const sealedNull = await Iron.seal(webCrypto, obj, password, nullOffset)
      // @ts-expect-error testing null localtimeOffsetMsec
      assert.deepEqual(await Iron.unseal(webCrypto, sealedNull, password, nullOffset), obj)
    })

    it('snapshots options before await', async () => {
      const options = Iron.clone(Iron.defaults)
      const mutate = () => {
        options.encryption.algorithm = 'aes-128-ctr'
        options.encryption.iterations = 2
      }
      const sealPromise = Iron.seal(webCrypto, obj, password, options)
      mutate()
      const sealed = await sealPromise
      Object.assign(options, Iron.clone(Iron.defaults))
      const unsealPromise = Iron.unseal(webCrypto, sealed, password, options)
      mutate()
      assert.deepEqual(await unsealPromise, obj)
    })

    it('turns object into a ticket then parses the ticket successfully (password buffer)', async () => {
      const key = Iron.randomBits(webCrypto, 256)
      const sealed = await Iron.seal(webCrypto, obj, key, Iron.defaults)
      const unsealed = await Iron.unseal(webCrypto, sealed, key, Iron.defaults)
      assert.deepEqual(unsealed, obj)
    })

    it('turns object into a ticket then parses the ticket successfully (password buffer in object)', async () => {
      const key = Iron.randomBits(webCrypto, 256)
      const sealed = await Iron.seal(webCrypto, obj, key, Iron.defaults)
      const unsealed = await Iron.unseal(webCrypto, sealed, { default: key }, Iron.defaults)
      assert.deepEqual(unsealed, obj)
    })

    it('does not mutate caller password buffers and snapshots them before await', async () => {
      const key = Iron.randomBits(webCrypto, 256)
      const copy = new Uint8Array(key)
      const sealPromise = Iron.seal(webCrypto, obj, key, Iron.defaults)
      key.fill(0)
      const sealed = await sealPromise
      const unsealKey = new Uint8Array(copy)
      const unsealPromise = Iron.unseal(webCrypto, sealed, unsealKey, Iron.defaults)
      unsealKey.fill(0)
      assert.deepEqual(await unsealPromise, obj)
    })

    it('accepts SharedArrayBuffer-backed Uint8Array passwords', async () => {
      const sab = new SharedArrayBuffer(32)
      const key = new Uint8Array(sab)
      key.set(Iron.randomBits(webCrypto, 256))
      const sealed = await Iron.seal(webCrypto, obj, key, Iron.defaults)
      assert.deepEqual(await Iron.unseal(webCrypto, sealed, key, Iron.defaults), obj)
    })

    it('works with a minimal _Crypto implementation', async () => {
      /** @type {WebCryptoLike} */
      const minimalCrypto = {
        getRandomValues: (array) => webCrypto.getRandomValues(array),
        subtle: {
          importKey: webCrypto.subtle.importKey.bind(webCrypto.subtle),
          deriveKey: webCrypto.subtle.deriveKey.bind(webCrypto.subtle),
          encrypt: webCrypto.subtle.encrypt.bind(webCrypto.subtle),
          decrypt: webCrypto.subtle.decrypt.bind(webCrypto.subtle),
          sign: webCrypto.subtle.sign.bind(webCrypto.subtle),
        },
      }
      const sealed = await Iron.seal(minimalCrypto, obj, password, Iron.defaults)
      assert.deepEqual(await Iron.unseal(minimalCrypto, sealed, password, Iron.defaults), obj)
      const tampered = sealed.slice(0, -1) + (sealed.endsWith('A') ? 'B' : 'A')
      await checkRejects(Iron.unseal(minimalCrypto, tampered, password, Iron.defaults), 'Bad hmac value')
    })

    it('does not zero key bytes that a _Crypto implementation may retain', async () => {
      /** @type {Uint8Array[]} */
      const seen = []
      const { subtle } = webCrypto
      /** @type {WebCryptoLike} */
      const spyCrypto = {
        getRandomValues: (array) => webCrypto.getRandomValues(array),
        subtle: {
          importKey: (format, data, ...rest) => {
            seen.push(new Uint8Array(data instanceof ArrayBuffer ? data : data.buffer))
            return subtle.importKey(format, data, ...rest)
          },
          deriveKey: subtle.deriveKey.bind(subtle),
          encrypt: subtle.encrypt.bind(subtle),
          decrypt: subtle.decrypt.bind(subtle),
          sign: subtle.sign.bind(subtle),
        },
      }
      const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1)
      await Iron.seal(spyCrypto, obj, password, Iron.defaults)
      await Iron.generateKey(spyCrypto, key, Iron.defaults.encryption)
      await Iron.encrypt(spyCrypto, key, Iron.defaults.encryption, 'data')
      assert.equal(seen.length, 3)
      assert.ok(seen.every((bytes) => bytes.some((byte) => byte !== 0)))
    })

    it('ignores the return value of getRandomValues', async () => {
      const voidCrypto = /** @type {any} */ ({
        subtle: webCrypto.subtle,
        getRandomValues: (/** @type {Uint8Array<ArrayBuffer>} */ array) => void webCrypto.getRandomValues(array),
      })
      const sealed = await Iron.seal(voidCrypto, obj, password, Iron.defaults)
      assert.deepEqual(await Iron.unseal(webCrypto, sealed, password, Iron.defaults), obj)
    })

    it('fails to turn object into a ticket (password buffer too short)', async () => {
      const key = Iron.randomBits(webCrypto, 128)
      await checkRejects(Iron.seal(webCrypto, obj, key, Iron.defaults), 'Key buffer (password) too small')
    })

    it('fails to turn object into a ticket (failed to stringify object)', async () => {
      /** @type {unknown[]} */
      const cyclic = []
      cyclic[0] = cyclic
      const key = Iron.randomBits(webCrypto, 128)
      await checkRejects(Iron.seal(webCrypto, cyclic, key, Iron.defaults), [
        'Converting circular structure to JSON',
        'JSON.stringify cannot serialize cyclic structures.',
      ])
    })

    it('turns object into a ticket then parses the ticket successfully (password object)', async () => {
      const sealed = await Iron.seal(webCrypto, obj, { id: '1', secret: password }, Iron.defaults)
      const unsealed = await Iron.unseal(webCrypto, sealed, { '1': password }, Iron.defaults)
      assert.deepEqual(unsealed, obj)
    })

    it('handles separate password buffers and strings (password object)', async () => {
      const key = { id: '1', encryption: Iron.randomBits(webCrypto, 256), integrity: Iron.randomBits(webCrypto, 256) }
      const sealed = await Iron.seal(webCrypto, obj, key, Iron.defaults)
      const unsealed = await Iron.unseal(webCrypto, sealed, { '1': key }, Iron.defaults)
      assert.deepEqual(unsealed, obj)

      const strKey = { id: '2', secret: undefined, encryption: password, integrity: password + '_integrity' }
      const sealed2 = await Iron.seal(webCrypto, obj, strKey, Iron.defaults)
      assert.deepEqual(await Iron.unseal(webCrypto, sealed2, { '2': strKey }, Iron.defaults), obj)
    })

    it('uses all bytes of a raw integrity key longer than 32 bytes', async () => {
      const key = { encryption: Iron.randomBits(webCrypto, 256), integrity: Iron.randomBits(webCrypto, 512) }
      const sealed = await Iron.seal(webCrypto, obj, key, Iron.defaults)
      assert.deepEqual(await Iron.unseal(webCrypto, sealed, { default: key }, Iron.defaults), obj)
      const mac = createHmac('sha256', key.integrity).update(sealed.split('*').slice(0, 6).join('*')).digest()
      assert.equal(sealed.split('*')[7], Iron.base64urlEncode(mac))

      // Ticket sealed by iron-webcrypto 1.2.1 with a 64-byte raw integrity key.
      const ticket =
        'Fe26.2***qIjYkhZrEGaFLZvXsrUf5g*KWIBJrYqFEi3rwp01IRUUBseoRR9Nwl1IhMETZ57C8k4IkUUY0gqaJAuhrE_6VHa***DkXfOmlfFVFwRvs2MvTFY2yBGDrK4hWRMge5x20Ht_k'
      const bytes = Uint8Array.from({ length: 64 }, (_, i) => i)
      const oldKey = { encryption: bytes.slice(0, 32), integrity: bytes }
      assert.deepEqual(await Iron.unseal(webCrypto, ticket, { default: oldKey }, Iron.defaults), obj)
    })

    it('handles a common password buffer (password object)', async () => {
      const key = { id: '1', secret: Iron.randomBits(webCrypto, 256) }
      const sealed = await Iron.seal(webCrypto, obj, key, Iron.defaults)
      const unsealed = await Iron.unseal(webCrypto, sealed, { '1': key }, Iron.defaults)
      assert.deepEqual(unsealed, obj)
    })

    it('fails to parse a sealed object when password not found', async () => {
      const sealed = await Iron.seal(webCrypto, obj, { id: '1', secret: password }, Iron.defaults)
      await checkRejects(Iron.unseal(webCrypto, sealed, { '2': password }, Iron.defaults), 'Cannot find password: 1')
    })

    describe('serialization', () => {
      it('preserves v1 permissive JSON serialization (Date, toJSON, empty plaintext -> null)', async () => {
        const now = new Date('2026-01-01T00:00:00.000Z')
        const sealed = await Iron.seal(webCrypto, { now }, password, Iron.defaults)
        assert.deepEqual(await Iron.unseal(webCrypto, sealed, password, Iron.defaults), { now: now.toISOString() })

        const { encrypted, key } = await Iron.encrypt(webCrypto, password, Iron.defaults.encryption, '')
        const macBase = `${Iron.macPrefix}**${key.salt}*${Iron.base64urlEncode(key.iv)}*${Iron.base64urlEncode(encrypted)}*`
        const mac = await Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, macBase)
        assert.equal(
          await Iron.unseal(webCrypto, `${macBase}*${mac.salt}*${mac.digest}`, password, Iron.defaults),
          null,
        )
      })
    })

    describe('encoding', () => {
      it('round-trips base64urlEncode and base64urlDecode including trailing padding', () => {
        assert.equal(Iron.base64urlEncode(''), '')
        assert.deepEqual(Iron.base64urlDecode(''), new Uint8Array())
        for (const sample of ['f', 'fo', 'foo', 'foob', 'fooba', 'foobar', 'hello 🌍']) {
          const encoded = Iron.base64urlEncode(sample)
          assert.equal(Iron.bufferToString(Iron.base64urlDecode(encoded)), sample)
          const padded = encoded + '='.repeat((4 - (encoded.length % 4)) % 4)
          assert.equal(Iron.bufferToString(Iron.base64urlDecode(padded)), sample)
        }
        assert.throws(() => Iron.base64urlDecode('a'), TypeError)
        assert.throws(() => Iron.base64urlDecode('ab=c'), /Invalid character = in base64 string\./)
        assert.throws(() => Iron.base64urlDecode('ab?c'), /Invalid character \? in base64 string\./)
        assert.throws(() => Iron.base64urlDecode('===='), /Invalid character = in base64 string\./)
      })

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
          for (const sample of ['', 'f', 'fo', 'foo', 'foob', 'fooba', 'foobar', 'hello 🌍', 'x'.repeat(120)]) {
            const encoded = Iron.base64urlEncode(sample)
            assert.equal(Iron.bufferToString(Iron.base64urlDecode(encoded)), sample)
          }
          const large = { data: 'a'.repeat(200) }
          const sealed = await Iron.seal(webCrypto, large, password, Iron.defaults)
          assert.deepEqual(await Iron.unseal(webCrypto, sealed, password, Iron.defaults), large)
        } finally {
          if (toBase64) Object.defineProperty(proto, 'toBase64', toBase64)
          if (toHex) Object.defineProperty(proto, 'toHex', toHex)
          if (fromBase64) Object.defineProperty(Uint8Array, 'fromBase64', fromBase64)
        }
        const longText = 'y'.repeat(120)
        assert.equal(Iron.bufferToString(Iron.base64urlDecode(Iron.base64urlEncode(longText))), longText)
      })
    })

    describe('randomBits', () => {
      it('rounds up non-multiple-of-8 bit counts and rejects invalid counts', () => {
        assert.equal(Iron.randomBits(webCrypto, 1).length, 1)
        assert.equal(Iron.randomBits(webCrypto, 12).length, 2)
        assert.throws(() => Iron.randomBits(webCrypto, 0), /Invalid random bits count/)
        assert.throws(() => Iron.randomBits(webCrypto, -8), /Invalid random bits count/)
        assert.throws(() => Iron.randomBits(webCrypto, Number.NaN), /Invalid random bits count/)
        assert.throws(() => Iron.randomBits(webCrypto, Infinity), /Invalid random bits count/)
      })
    })

    describe('generateKey', () => {
      it('generates an integrity key with defaults.integrity without requiring hmac: true', async () => {
        const key = await Iron.generateKey(webCrypto, password, Iron.defaults.integrity)
        assert.equal(key.key.algorithm.name, 'HMAC')
        assert.equal(key.iv, undefined)
      })

      it('returns an error when password is missing or spoofed', async () => {
        // @ts-expect-error testing missing password and options
        await checkRejects(Iron.generateKey(webCrypto, null, null), 'Empty password')
        // @ts-expect-error testing spoofed array-like password
        await checkRejects(Iron.generateKey(webCrypto, { length: 32 }, Iron.defaults.encryption), 'Empty password')
      })

      it('returns an error when password is too short', async () => {
        await checkRejects(
          Iron.generateKey(webCrypto, 'password', Iron.defaults.encryption),
          'Password string too short (min 32 characters required)',
        )
      })

      it('returns an error when options are missing', async () => {
        // @ts-expect-error testing null options
        await checkRejects(Iron.generateKey(webCrypto, password, null), 'Bad options')
        // @ts-expect-error testing non-object options
        await checkRejects(Iron.generateKey(webCrypto, password, 'abc'), 'Bad options')
      })

      it('returns an error when an unknown or prototype algorithm is specified', async () => {
        await checkRejects(
          // @ts-expect-error testing unknown algorithm
          Iron.generateKey(webCrypto, password, { algorithm: 'unknown' }),
          'Unknown algorithm: unknown',
        )
        await checkRejects(
          // @ts-expect-error testing prototype algorithm name
          Iron.generateKey(webCrypto, password, { algorithm: 'toString' }),
          'Unknown algorithm: toString',
        )
      })

      it('returns an error when no salt and no salt bits are provided', async () => {
        /** @type {import('iron-webcrypto').GenerateKeyOptions<'sha256'>} */
        const options = { algorithm: 'sha256', iterations: 2, minPasswordlength: 32 }
        await checkRejects(Iron.generateKey(webCrypto, password, options), 'Missing salt and saltBits options')
      })

      it('returns an error when invalid salt bits are provided', async () => {
        /** @type {import('iron-webcrypto').GenerateKeyOptions<'sha256'>} */
        const options = { saltBits: 999_999_999_999_999, algorithm: 'sha256', iterations: 2, minPasswordlength: 32 }
        await checkRejects(Iron.generateKey(webCrypto, password, options), [
          'Invalid typed array length',
          'Array buffer allocation failed',
          'length too large',
          'Out of memory',
          'exceeds the number of bytes of entropy',
        ])
      })

      it('validates iterations and minPasswordlength', async () => {
        await checkRejects(
          Iron.generateKey(webCrypto, password, { ...Iron.defaults.encryption, iterations: 0 }),
          'Bad options: iterations',
        )
        await checkRejects(
          Iron.generateKey(webCrypto, password, { ...Iron.defaults.encryption, minPasswordlength: Number.NaN }),
          'Bad options: minPasswordlength',
        )
      })
    })

    describe('encrypt', () => {
      it('returns an error when password is missing or algorithm is not a cipher', async () => {
        // @ts-expect-error testing missing password and options
        await checkRejects(Iron.encrypt(webCrypto, null, null, 'data'), 'Empty password')
        await checkRejects(
          // @ts-expect-error testing integrity options passed to encrypt
          Iron.encrypt(webCrypto, password, Iron.defaults.integrity, 'data'),
          'Unknown algorithm: sha256',
        )
      })

      it('snapshots data and algorithm before awaiting in encrypt and decrypt', async () => {
        const plain = new Uint8Array([65])
        const encOpts = { ...Iron.defaults.encryption }
        // @ts-expect-error testing Uint8Array input passed to encrypt at runtime
        const encPromise = Iron.encrypt(webCrypto, password, encOpts, plain)
        plain[0] = 66
        encOpts.algorithm = 'aes-128-ctr'
        const { encrypted, key } = await encPromise

        const ct = new Uint8Array(encrypted)
        const decOpts = { ...Iron.defaults.encryption, salt: key.salt, iv: key.iv }
        const decPromise = Iron.decrypt(webCrypto, password, decOpts, ct)
        ct.fill(0)
        decOpts.algorithm = 'aes-128-ctr'
        assert.equal(await decPromise, 'A')
      })
    })

    describe('decrypt', () => {
      it('replaces invalid UTF-8 bytes with U+FFFD', async () => {
        const iv = Iron.randomBits(webCrypto, 128)
        const options = { ...Iron.defaults.encryption, iv, salt: 'salt' }
        const { key } = await Iron.generateKey(webCrypto, password, options)
        const data = new Uint8Array([0xff, 0x41])
        const encrypted = await webCrypto.subtle.encrypt({ name: 'AES-CBC', iv: new Uint8Array(iv) }, key, data)
        assert.equal(await Iron.decrypt(webCrypto, password, options, new Uint8Array(encrypted)), '\ufffdA')
        assert.equal(Iron.bufferToString(data), '\ufffdA')
      })

      it('preserves a leading U+FEFF (BOM)', async () => {
        const bomText = '\ufeffadmin'
        const { encrypted, key } = await Iron.encrypt(webCrypto, password, Iron.defaults.encryption, bomText)
        const options = { ...Iron.defaults.encryption, salt: key.salt, iv: key.iv }
        assert.equal(await Iron.decrypt(webCrypto, password, options, encrypted), bomText)
      })

      it('returns an error when password is missing or algorithm is not a cipher', async () => {
        // @ts-expect-error testing missing password and options
        await checkRejects(Iron.decrypt(webCrypto, null, null, 'data'), 'Empty password')
        await checkRejects(
          // @ts-expect-error testing integrity options passed to decrypt
          Iron.decrypt(webCrypto, password, Iron.defaults.integrity, 'data'),
          'Unknown algorithm: sha256',
        )
        await checkRejects(
          Iron.decrypt(webCrypto, password, { ...Iron.defaults.encryption, salt: 'ab'.repeat(32) }, new Uint8Array(16)),
          'Missing iv',
        )
        await checkRejects(
          Iron.decrypt(
            webCrypto,
            password,
            { ...Iron.defaults.encryption, iv: Iron.randomBits(webCrypto, 128) },
            new Uint8Array(16),
          ),
          'Missing salt',
        )
        await checkRejects(
          Iron.decrypt(
            webCrypto,
            password,
            { ...Iron.defaults.encryption, iv: Iron.randomBits(webCrypto, 128), salt: '' },
            new Uint8Array(16),
          ),
          'Missing salt',
        )
        await checkRejects(
          Iron.encrypt(webCrypto, password, Iron.defaults.encryption, 'a\ud800'),
          'Data must be a well-formed string',
        )
        const rawJSON = /** @type {{ rawJSON?: (text: string) => unknown }} */ (JSON).rawJSON
        if (typeof rawJSON === 'function') {
          await checkRejects(
            Iron.seal(webCrypto, { bad: rawJSON('"a\ud800"') }, password, Iron.defaults),
            'Data must be a well-formed string',
          )
        }
      })
    })

    describe('hmacWithPassword', () => {
      it('returns an error when password is missing or algorithm is not a MAC', async () => {
        // @ts-expect-error testing missing password and options
        await checkRejects(Iron.hmacWithPassword(webCrypto, null, null, 'data'), 'Empty password')
        await checkRejects(
          // @ts-expect-error testing encryption options passed to hmacWithPassword
          Iron.hmacWithPassword(webCrypto, password, Iron.defaults.encryption, 'data'),
          'Unknown algorithm: aes-256-cbc',
        )
      })

      it('produces the same mac when used with buffer password', async () => {
        const data = 'Not so random'
        const key = Iron.randomBits(webCrypto, 256)
        const hmac = createHmac(Iron.defaults.integrity.algorithm, key).update(data)
        const digest = Iron.base64urlEncode(hmac.digest())
        const mac = await Iron.hmacWithPassword(webCrypto, key, Iron.defaults.integrity, data)
        assert.equal(mac.digest, digest)
      })

      it('rejects strings with unpaired surrogates', async () => {
        await assert.rejects(
          Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, 'a\ud800'),
          new TypeError('Data must be a well-formed string'),
        )
        await assert.rejects(
          Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, 'a\udfff'),
          new TypeError('Data must be a well-formed string'),
        )
        // A character outside the BMP is a valid pair of surrogates, and it is still accepted.
        const mac = await Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, 'hello 🌍')
        assert.equal(mac.digest.length, 43)
      })
    })

    describe('seal', () => {
      it('returns an error when password is missing', async () => {
        // @ts-expect-error testing missing password
        await checkRejects(Iron.seal(webCrypto, 'data', null, Iron.defaults), 'Empty password')
      })

      it('returns an error when options are invalid', async () => {
        // @ts-expect-error testing null options
        await checkRejects(Iron.seal(webCrypto, 'data', password, null), 'Bad options')
        await checkRejects(
          // @ts-expect-error testing missing encryption options
          Iron.seal(webCrypto, 'data', password, { ...Iron.defaults, encryption: null }),
          'Bad options',
        )
        // @ts-expect-error testing missing integrity options
        await checkRejects(Iron.seal(webCrypto, 'data', password, { ...Iron.defaults, integrity: null }), 'Bad options')
        const options = Iron.clone(Iron.defaults)
        // @ts-expect-error testing empty integrity options
        options.integrity = {}
        await checkRejects(Iron.seal(webCrypto, 'data', password, options), 'Unknown algorithm: undefined')
        await checkRejects(
          Iron.seal(webCrypto, 'data', password, { ...Iron.defaults, ttl: Number.NaN }),
          'Bad options: ttl',
        )
        await checkRejects(Iron.seal(webCrypto, 'data', password, { ...Iron.defaults, ttl: 1e21 }), 'Bad options: ttl')
        await checkRejects(
          Iron.seal(webCrypto, 'data', password, { ...Iron.defaults, ttl: Number.MAX_VALUE }),
          'Bad options: ttl',
        )
      })

      it('accepts fractional, negative, very large, and missing ttl values', async () => {
        for (const ttl of [16.1 * 1000, 60_000.5, -1000, Number.MAX_SAFE_INTEGER * 1000]) {
          const options = { ...Iron.defaults, ttl }
          const before = Date.now()
          const sealed = await Iron.seal(webCrypto, obj, password, options)
          const expiration = Number(sealed.split('*')[5])
          assert.ok(expiration >= Math.floor(before + ttl) && expiration <= Date.now() + ttl)
          assert.deepEqual(await Iron.unseal(webCrypto, sealed, password, options), obj)
        }
        const { ttl: _, ...options } = Iron.defaults
        // @ts-expect-error testing missing ttl
        const sealed = await Iron.seal(webCrypto, obj, password, options)
        assert.equal(sealed.split('*')[5], '')
      })

      it('writes the local clock plus ttl as the expiration', async () => {
        const sealed = await atTime(1_000_000_000_000, (localtimeOffsetMsec) =>
          Iron.seal(webCrypto, obj, password, { ...Iron.defaults, ttl: 5000, localtimeOffsetMsec }),
        )
        assert.equal(sealed.split('*')[5], '1000000005000')
        await checkRejects(
          Iron.seal(webCrypto, obj, password, { ...Iron.defaults, localtimeOffsetMsec: Number.NaN }),
          'Bad options: localtimeOffsetMsec',
        )
      })

      it('ignores iv and salt properties passed on step options', async () => {
        const staticIv = new Uint8Array(16).fill(1)
        const options = {
          ...Iron.defaults,
          encryption: { ...Iron.defaults.encryption, iv: staticIv, salt: 'deadbeef' },
          integrity: { ...Iron.defaults.integrity, salt: 'cafebabe' },
        }
        const first = (await Iron.seal(webCrypto, obj, password, options)).split('*')
        const second = (await Iron.seal(webCrypto, obj, password, options)).split('*')
        assert.notEqual(first[2], 'deadbeef')
        assert.notEqual(first[6], 'cafebabe')
        for (const i of [2, 3, 6]) assert.notEqual(first[i], second[i])
        assert.deepEqual(await Iron.unseal(webCrypto, first.join('*'), password, options), obj)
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
          const a = (await Iron.seal(webCrypto, obj, password, Iron.defaults)).split('*')
          const b = (await Iron.seal(webCrypto, obj, password, Iron.defaults)).split('*')
          assert.notEqual(a[2], b[2])
          assert.notEqual(a[3], b[3])
          assert.notEqual(a[6], b[6])
        } finally {
          delete (/** @type {Record<string, unknown>} */ (Object.prototype).salt)
          delete (/** @type {Record<string, unknown>} */ (Object.prototype).iv)
        }
      })

      it('returns an error when password.id is invalid', async () => {
        await checkRejects(
          Iron.seal(webCrypto, 'data', { id: 'asd$', secret: 'asd' }, Iron.defaults),
          'Invalid password id',
        )
        await checkRejects(
          // @ts-expect-error testing non-string password id
          Iron.seal(webCrypto, 'data', { id: 123, secret: password }, Iron.defaults),
          'Invalid password id',
        )
      })
    })

    describe('unseal', () => {
      it('unseals @hapi/iron 7.0.1 reference tickets', async () => {
        const ticket =
          'Fe26.2**0cdd607945dd1dffb7da0b0bf5f1a7daa6218cbae14cac51dcbd91fb077aeb5b*aOZLCKLhCt0D5IU1qLTtYw*g0ilNDlQ3TsdFUqJCqAm9iL7Wa60H7eYcHL_5oP136TOJREkS3BzheDC1dlxz5oJ**05b8943049af490e913bbc3a2485bee2aaf7b823f4c41d0ff0b7c168371a3772*R8yscVdTBRMdsoVbdDiFmUL8zb-c3PQLGJn4Y8C-AqI'
        assert.deepEqual(await Iron.unseal(webCrypto, ticket, password, Iron.defaults), obj)

        const ctrTicket =
          'Fe26.2**63c87cc87254b834dbb13cc62abc8713d1da035a9b38f54e5d5795135e217167*TpIsHHn-7txnl14Or7-D6A*HFGMGpcTRPUBSTQobuo27KOZ76MhVWgOsjA5SkFoy3vyqaHuixbd**3c8c403569a744a39c58adfb81e654f6860cb01f145488313e1895276e719f52*d5J1jY3WxP61klQza6q7zTqiYpjWPwocqHmjtDcSeq0'
        const options = Iron.clone(Iron.defaults)
        options.encryption.algorithm = 'aes-128-ctr'
        assert.deepEqual(await Iron.unseal(webCrypto, ctrTicket, password, options), obj)

        const rawKey = Uint8Array.from({ length: 32 }, (_, i) => i)
        const rawTicket =
          'Fe26.2***1ZUiwehX6BUsEuWnFmBeow*5vzHbvrlwmeuaGLM8O-AyAaXDAHN5EPeR2nLcfZ5-gFFv7WfbjXrl-xoh0lsZ9OX***L1s_wTv3d6kL8cMOd2W3aQWJenc_cBtO_5Hq1xqdNKE'
        assert.deepEqual(await Iron.unseal(webCrypto, rawTicket, rawKey, Iron.defaults), obj)
      })

      it('unseals tickets sealed by iron-webcrypto 1.2.1', async () => {
        const rawKey = Uint8Array.from({ length: 32 }, (_, i) => i)
        const slow = Iron.clone(Iron.defaults)
        slow.encryption.iterations = slow.integrity.iterations = 1000
        const ctr = Iron.clone(Iron.defaults)
        ctr.encryption.algorithm = 'aes-128-ctr'
        /** @type {[string, Parameters<typeof Iron.unseal>[2], import('iron-webcrypto').SealOptions][]} */
        const tickets = [
          [
            'Fe26.2*key_1*742277cfbef5bc322d5c791a251d5afe861bd5691d99ae58e435c8a4bb74d1c3*7Jed9EdAV3VeYQf0cBa3-Q*ory8UJsifObdUdRYIWgO3vElWTXhYlBSSyxzlD9fifFRKmoUtFpxC_tRe3YmGp81**ca5f0148a9de7360e79561586164776af23a8998b0cc7072e9eb65d06acde15e*CxvLoFYlcel9qVwpvdK6oZ-TPlcYttb4fUMuovrMXec',
            { key_1: password },
            Iron.defaults,
          ],
          [
            'Fe26.2**7f1805541fc84b78f5a4581c2d384a071b2cde069207b4197a2121449a57ee18*nBuqaS1MxnvtrWOnKt2wMA*dy2jUObXoXnp-I9nNlVdR1b9rjrTAwMgFZOe-LF23La80eiTo6D4fynGPWdzGu_F*4102444800000*178743b0e4d4b5bad716fb6b6c36ac9fe2248f12bc34bf1701b8d8a80cd012fa*6SozaeVvAYdGplLKwp5saYY0q3K0pL9vOSCAlKYCrNs',
            password,
            Iron.defaults,
          ],
          [
            'Fe26.2**d64b41c21ed83b7926cac0dc9c3c6541fa13e61eabe23335d05e426615bdc0ee*pgTdTz4GEEecsS5Z6wTedw*rczLUlDRIE5X4TX-L4zytnV6EQ9kE2QPgTxEDVnjkl-m1xYCIAKjhg8lgMdG3S5V**cd0b8cf2bf4ec0162dd1ac1dca38cbf91ddc04772012c8821b98bd5a3082693f*1AHZjHoF6Q7Q3U-tXP-X1vcAnao0TaKDPco7w301SEw',
            { default: { encryption: password, integrity: password + '_integrity' } },
            Iron.defaults,
          ],
          [
            'Fe26.2**331d5ea78638aac161d0efc396fc5f987d0ac76c8eed820df558c0fc8608f3e5*vdFxsQHUHxKWyM_DuM3UPQ*YQa9oqyM2-9RLqKrHP-JVbEwgWeE4lm1vwaDYxRB1Ci58CCGzI3fgtsW60Ujvm7a**798632eccb20b381639f5a93c234fd50272d45d3cd01ad02a73a4bb06b44c9c1*7y90IS9nm-eLUse-gYx2jYtXt_9e5pFNeDUdVdu49Q0',
            password,
            slow,
          ],
          [
            'Fe26.2**7b239df0032ed06e03cb0ce056c33c78cbb47736f292011d75f7e3d6e004b101*Qrurz4B9vrFwMERyfCVIYQ*ed7NAmSp2rfHFOliBkEvKMKCtyLwsBG_Y6f7UOUg_MYcWXDiE4MS**bb4753fcf019eee5b9164f458a4df758f4f036aa9ce31f5790a267de632468c6*dE9su7g3vgJpWzgryIZ6pYX7SZLz55HVqrcmzqSNhGI',
            password,
            ctr,
          ],
          [
            'Fe26.2***Nwugq59fB9_VVMEatqv35A*xqconQzQ1ZE_wdRVBiwAgIo2fflRe-fo-fzAbEEjAETiodCuBaHtIP7rECb91PgY***vZDEfVPs6fg6jd0UpZ4puHSrKWFov25yi1esidP-6xs',
            rawKey,
            Iron.defaults,
          ],
        ]
        for (const [ticket, key, options] of tickets) {
          assert.deepEqual(await Iron.unseal(webCrypto, ticket, key, options), obj)
        }
      })

      it('returns an error when any component after the prefix is modified', async () => {
        const options = { ...Iron.defaults, ttl: 60_000 }
        const sealed = await Iron.seal(webCrypto, obj, { id: 'a', secret: password }, options)
        const parts = sealed.split('*')
        const passwords = { a: password, b: password }
        for (let i = 1; i < parts.length; i++) {
          const part = parts[i]
          assert.ok(part)
          const changed =
            i === 1 ? 'b' : i === 5 ? String(Number(part) + 1) : (part[0] === 'c' ? 'd' : 'c') + part.slice(1)
          const forged = parts.map((value, index) => (index === i ? changed : value)).join('*')
          await checkRejects(Iron.unseal(webCrypto, forged, passwords, options), 'Bad hmac value')
        }
      })

      it('returns an error when number of sealed components is wrong or input is not a string', async () => {
        const ticket =
          'x*Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
        await checkRejects(
          Iron.unseal(webCrypto, ticket, password, Iron.defaults),
          'Incorrect number of sealed components',
        )
        await checkRejects(
          // @ts-expect-error testing non-string sealed input
          Iron.unseal(webCrypto, 123, password, Iron.defaults),
          'Incorrect number of sealed components',
        )
        await checkRejects(
          Iron.unseal(webCrypto, '*'.repeat(100_000), password, Iron.defaults),
          'Incorrect number of sealed components',
        )
      })

      it('returns an error when password is missing or prototype-chain key id is used', async () => {
        const ticket =
          'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
        // @ts-expect-error testing missing password
        await checkRejects(Iron.unseal(webCrypto, ticket, null, Iron.defaults), 'Empty password')

        const baseParts = ticket.split('*')
        for (const protoId of ['toString', 'constructor', 'valueOf', '__proto__']) {
          const mutated = [...baseParts]
          mutated[1] = protoId
          await checkRejects(
            Iron.unseal(webCrypto, mutated.join('*'), { default: password }, Iron.defaults),
            `Cannot find password: ${protoId}`,
          )
        }

        const inherited = Object.create({ k1: password })
        const inheritedTicket = await Iron.seal(webCrypto, obj, { id: 'k1', secret: password }, Iron.defaults)
        await checkRejects(
          Iron.unseal(webCrypto, inheritedTicket, inherited, Iron.defaults),
          'Cannot find password: k1',
        )

        const badIdParts = [...baseParts]
        badIdParts[1] = 'x\nFAKE LOG \u001b[2K<b>'
        await assert.rejects(
          Iron.unseal(webCrypto, badIdParts.join('*'), { default: password }, Iron.defaults),
          (err) => {
            assert.ok(err instanceof Error)
            assert.equal(err.message, 'Cannot find password: [invalid]')
            return true
          },
        )

        const longIdParts = [...baseParts]
        longIdParts[1] = 'a'.repeat(1000)
        await assert.rejects(
          Iron.unseal(webCrypto, longIdParts.join('*'), { default: password }, Iron.defaults),
          (err) => {
            assert.ok(err instanceof Error)
            assert.equal(err.message, `Cannot find password: ${'a'.repeat(64)}...`)
            return true
          },
        )
      })

      it('returns an error when options are invalid', async () => {
        const sealed = await Iron.seal(webCrypto, obj, password, Iron.defaults)
        // @ts-expect-error testing null options
        await checkRejects(Iron.unseal(webCrypto, sealed, password, null), 'Bad options')
        await checkRejects(
          // @ts-expect-error testing missing encryption options
          Iron.unseal(webCrypto, sealed, password, { ...Iron.defaults, encryption: null }),
          'Bad options',
        )
        await checkRejects(
          // @ts-expect-error testing missing integrity options
          Iron.unseal(webCrypto, sealed, password, { ...Iron.defaults, integrity: null }),
          'Bad options',
        )
      })

      it('returns an error when mac prefix is wrong', async () => {
        const ticket =
          'Fe27.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU'
        await checkRejects(Iron.unseal(webCrypto, ticket, password, Iron.defaults), 'Wrong mac prefix')
      })

      it('returns an error when integrity check fails or HMAC/hmacSalt is malleable', async () => {
        const ticket =
          'Fe26.2**b3ad22402ccc60fa4d527f7d1c9ff2e37e9b2e5723e9e2ffba39a489e9849609*QKCeXLs6Rp7f4LL56V7hBg*OvZEoAq_nGOpA1zae-fAtl7VNCNdhZhCqo-hWFCBeWuTTpSupJ7LxQqzSQBRAcgw**72018a21d3fac5c1608a0f9e461de0fcf17b2befe97855978c17a793faa01db1*Qj53DFE3GZd5yigt-mVl9lnp0VUoSjh5a5jgDmod1EZ'
        await checkRejects(Iron.unseal(webCrypto, ticket, password, Iron.defaults), 'Bad hmac value')

        const valid = await Iron.seal(webCrypto, obj, password, Iron.defaults)
        const parts = valid.split('*')
        const mac = parts[7]
        assert.ok(mac)
        await checkRejects(
          Iron.unseal(webCrypto, `${parts.slice(0, 7).join('*')}*${mac}=`, password, Iron.defaults),
          'Bad hmac value',
        )
        await checkRejects(
          Iron.unseal(webCrypto, `${parts.slice(0, 7).join('*')}* ${mac}`, password, Iron.defaults),
          'Bad hmac value',
        )
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
        const lastChar = mac[mac.length - 1]
        assert.ok(lastChar)
        const flippedLast = alphabet[alphabet.indexOf(lastChar) ^ 1]
        await checkRejects(
          Iron.unseal(
            webCrypto,
            `${parts.slice(0, 7).join('*')}*${mac.slice(0, -1)}${flippedLast}`,
            password,
            Iron.defaults,
          ),
          'Bad hmac value',
        )

        const rawKey = Iron.randomBits(webCrypto, 256)
        const rawSealed = await Iron.seal(webCrypto, obj, rawKey, Iron.defaults)
        const rawParts = rawSealed.split('*')
        rawParts[6] = 'injected-salt'
        await checkRejects(Iron.unseal(webCrypto, rawParts.join('*'), rawKey, Iron.defaults), 'Bad hmac value')
      })

      it('verifies HMAC locally via subtle.sign instead of relying on subtle.verify', async () => {
        const sealed = await Iron.seal(webCrypto, obj, password, Iron.defaults)
        const tampered = sealed.slice(0, -1) + (sealed.endsWith('A') ? 'B' : 'A')
        const noVerifyCrypto = {
          getRandomValues: webCrypto.getRandomValues.bind(webCrypto),
          subtle: {
            importKey: webCrypto.subtle.importKey.bind(webCrypto.subtle),
            deriveKey: webCrypto.subtle.deriveKey.bind(webCrypto.subtle),
            encrypt: webCrypto.subtle.encrypt.bind(webCrypto.subtle),
            decrypt: webCrypto.subtle.decrypt.bind(webCrypto.subtle),
            sign: webCrypto.subtle.sign.bind(webCrypto.subtle),
            verify: () => Promise.reject(new Error('subtle.verify should not be called')),
          },
        }
        assert.deepEqual(await Iron.unseal(noVerifyCrypto, sealed, password, Iron.defaults), obj)
        await checkRejects(Iron.unseal(noVerifyCrypto, tampered, password, Iron.defaults), 'Bad hmac value')
      })

      it('returns an error when decryption fails', async () => {
        const macBaseString =
          'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M??*'
        const options = {
          ...Iron.defaults.integrity,
          salt: 'ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5',
        }
        const mac = await Iron.hmacWithPassword(webCrypto, password, options, macBaseString)
        const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
        await checkRejects(
          Iron.unseal(webCrypto, ticket, password, Iron.defaults),
          'Invalid character ? in base64 string.',
        )
      })

      it('returns an error when iv base64 decoding fails', async () => {
        const macBaseString =
          'Fe26.2**a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*D3DLEoi-Hn3c972TPpZXqw??*mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M*'
        const options = {
          ...Iron.defaults.integrity,
          salt: 'ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5',
        }
        const mac = await Iron.hmacWithPassword(webCrypto, password, options, macBaseString)
        const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
        await checkRejects(
          Iron.unseal(webCrypto, ticket, password, Iron.defaults),
          'Invalid character ? in base64 string.',
        )
      })

      it('returns an error when decrypted object is invalid JSON', async () => {
        const badJson = '{asdasd'
        const { encrypted, key } = await Iron.encrypt(webCrypto, password, Iron.defaults.encryption, badJson)
        const encryptedB64 = Iron.base64urlEncode(encrypted)
        const iv = Iron.base64urlEncode(key.iv)
        const macBaseString = `${Iron.macPrefix}**${key.salt}*${iv}*${encryptedB64}*`
        const mac = await Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, macBaseString)
        const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
        await checkRejects(Iron.unseal(webCrypto, ticket, password, Iron.defaults), [
          "Expected property name or '}' in JSON at position 1",
          'Unexpected token a in JSON at position 1',
          "JSON Parse error: Expected '}'",
        ])
      })

      it('rejects BOM-prefixed JSON on unseal', async () => {
        const { encrypted, key } = await Iron.encrypt(webCrypto, password, Iron.defaults.encryption, '\ufeff{"a":1}')
        const macBase = `${Iron.macPrefix}**${key.salt}*${Iron.base64urlEncode(key.iv)}*${Iron.base64urlEncode(encrypted)}*`
        const mac = await Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, macBase)
        await assert.rejects(
          Iron.unseal(webCrypto, `${macBase}*${mac.salt}*${mac.digest}`, password, Iron.defaults),
          SyntaxError,
        )
      })

      it('rejects non-UTF-8 decrypted plaintext', async () => {
        const key = await Iron.generateKey(webCrypto, password, Iron.defaults.encryption)
        const encrypted = new Uint8Array(
          await webCrypto.subtle.encrypt(
            { name: 'AES-CBC', iv: new Uint8Array(key.iv) },
            key.key,
            new Uint8Array([0xff, 0xfe]),
          ),
        )
        const macBase = `${Iron.macPrefix}**${key.salt}*${Iron.base64urlEncode(key.iv)}*${Iron.base64urlEncode(encrypted)}*`
        const mac = await Iron.hmacWithPassword(webCrypto, password, Iron.defaults.integrity, macBase)
        await assert.rejects(
          Iron.unseal(webCrypto, `${macBase}*${mac.salt}*${mac.digest}`, password, Iron.defaults),
          TypeError,
        )
      })

      it('returns an error when expired or timestampSkewSec is invalid', async () => {
        const macBaseString =
          'Fe26.2**a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*nTsatb7AQE1t0uMXDx-2aw*uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*1380495854060'
        const options = {
          ...Iron.defaults.integrity,
          salt: 'e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3',
        }
        const mac = await Iron.hmacWithPassword(webCrypto, password, options, macBaseString)
        const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
        await checkRejects(Iron.unseal(webCrypto, ticket, password, Iron.defaults), 'Expired seal')
        await checkRejects(
          Iron.unseal(webCrypto, ticket, password, { ...Iron.defaults, timestampSkewSec: Number.NaN }),
          'Bad options: timestampSkewSec',
        )
      })

      it('uses 60 seconds of skew and no minimum password length when they are missing', async () => {
        const { timestampSkewSec: _, ...options } = Iron.clone(Iron.defaults)
        // @ts-expect-error testing missing minPasswordlength
        delete options.encryption.minPasswordlength
        // @ts-expect-error testing missing minPasswordlength
        delete options.integrity.minPasswordlength
        for (const [offset, expired] of /** @type {const} */ ([
          [-30_000, false],
          [-90_000, true],
        ])) {
          const past = { ...options, timestampSkewSec: 60, ttl: 1000, localtimeOffsetMsec: offset - 1000 }
          const sealed = await Iron.seal(webCrypto, obj, 'short', past)
          // @ts-expect-error testing missing timestampSkewSec
          const promise = Iron.unseal(webCrypto, sealed, 'short', options)
          if (expired) await checkRejects(promise, 'Expired seal')
          else assert.deepEqual(await promise, obj)
        }
      })

      it('expires a ticket exactly at the end of the clock skew', async () => {
        const ticket =
          'Fe26.2**7f1805541fc84b78f5a4581c2d384a071b2cde069207b4197a2121449a57ee18*nBuqaS1MxnvtrWOnKt2wMA*dy2jUObXoXnp-I9nNlVdR1b9rjrTAwMgFZOe-LF23La80eiTo6D4fynGPWdzGu_F*4102444800000*178743b0e4d4b5bad716fb6b6c36ac9fe2248f12bc34bf1701b8d8a80cd012fa*6SozaeVvAYdGplLKwp5saYY0q3K0pL9vOSCAlKYCrNs'
        const expiration = 4_102_444_800_000
        /** @param {number} now @param {number} timestampSkewSec */
        const unsealAt = (now, timestampSkewSec) =>
          atTime(now, (localtimeOffsetMsec) =>
            Iron.unseal(webCrypto, ticket, password, { ...Iron.defaults, timestampSkewSec, localtimeOffsetMsec }),
          )
        for (const skew of [0, 60]) {
          assert.deepEqual(await unsealAt(expiration + skew * 1000 - 1, skew), obj)
          await checkRejects(unsealAt(expiration + skew * 1000, skew), 'Expired seal')
        }
      })

      it('returns an error when expiration is invalid', async () => {
        const macBaseString =
          'Fe26.2**a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*nTsatb7AQE1t0uMXDx-2aw*uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*a'
        const options = {
          ...Iron.defaults.integrity,
          salt: 'e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3',
        }
        const mac = await Iron.hmacWithPassword(webCrypto, password, options, macBaseString)
        const ticket = `${macBaseString}*${mac.salt}*${mac.digest}`
        await checkRejects(Iron.unseal(webCrypto, ticket, password, Iron.defaults), 'Invalid expiration')
      })

      it('accepts a Proxy with a string-only get trap as key map', async () => {
        const sealed = await Iron.seal(webCrypto, obj, { id: 'k', secret: password }, Iron.defaults)
        const proxyMap = new Proxy(
          { k: password },
          {
            get(target, prop, receiver) {
              if (typeof prop !== 'string') throw new TypeError('string keys only')
              return Reflect.get(target, prop, receiver)
            },
          },
        )
        assert.deepEqual(await Iron.unseal(webCrypto, sealed, proxyMap, Iron.defaults), obj)
      })
    })
  })
}
