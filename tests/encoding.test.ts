// Direct unit tests for src/encoding.ts, including pure-JS fallback paths used on Node.js 22/24.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  decodeBase64url,
  decodeCanonicalBase64url,
  decodeUtf8,
  encodeBase64url,
  encodeHex,
  encodeUtf8,
  timingSafeEqual,
} from '../src/encoding.ts'
import { countingBytes, utf8 } from './helpers.ts'

const BASE64URL_VECTORS: [label: string, bytes: Uint8Array, encoded: string][] = [
  ['empty input', new Uint8Array(), ''],
  ['"f"', utf8('f'), 'Zg'],
  ['"fo"', utf8('fo'), 'Zm8'],
  ['"foo"', utf8('foo'), 'Zm9v'],
  ['"foob"', utf8('foob'), 'Zm9vYg'],
  ['"fooba"', utf8('fooba'), 'Zm9vYmE'],
  ['"foobar"', utf8('foobar'), 'Zm9vYmFy'],
  ['"Hello"', utf8('Hello'), 'SGVsbG8'],
  ['bytes producing "-" and "_"', Uint8Array.of(251, 255), '-_8'],
  ['non-ASCII UTF-8', utf8('a Ā 𐀀 文 🦄'), 'YSDEgCDwkICAIOaWhyDwn6aE'],
  ['URL-reserved bytes', utf8('subjects?_d=1 🦄'), 'c3ViamVjdHM_X2Q9MSDwn6aE'],
]

/** Shadows native Uint8Array encoding methods on a single instance to exercise pure-JS fallbacks locally. */
function withoutNativeEncoders(bytes: Uint8Array): Uint8Array {
  return Object.assign(new Uint8Array(bytes), { toBase64: undefined, toHex: undefined })
}

/** Runs `fn` with `Uint8Array.fromBase64` temporarily hidden to exercise the pure-JS base64url decoder. */
function withoutNativeDecoder<T>(fn: () => T): T {
  const original = Object.getOwnPropertyDescriptor(Uint8Array, 'fromBase64')
  Object.defineProperty(Uint8Array, 'fromBase64', { value: undefined, configurable: true, writable: true })
  try {
    return fn()
  } finally {
    if (original) Object.defineProperty(Uint8Array, 'fromBase64', original)
    else delete (Uint8Array as { fromBase64?: unknown }).fromBase64
  }
}

describe('encodeBase64url', () => {
  for (const [label, bytes, encoded] of BASE64URL_VECTORS) {
    it(`encodes ${label} as "${encoded}" (native and fallback)`, () => {
      assert.equal(encodeBase64url(bytes), encoded)
      assert.equal(encodeBase64url(withoutNativeEncoders(bytes)), encoded)
    })
  }

  it('encodes subarrays of every length mod 3', () => {
    const src = Uint8Array.of(0, 102, 111, 111, 98, 0)
    assert.equal(encodeBase64url(src.subarray(1, 2)), 'Zg')
    assert.equal(encodeBase64url(src.subarray(1, 3)), 'Zm8')
    assert.equal(encodeBase64url(src.subarray(1, 4)), 'Zm9v')
    assert.equal(encodeBase64url(src.subarray(1, 5)), 'Zm9vYg')
  })

  it('round-trips large buffers across 64 KiB boundaries', () => {
    for (const size of [65_534, 65_535, 65_536, 131_068, 131_069, 131_070, 131_071, 200_000]) {
      const input = countingBytes(size)
      const encoded = encodeBase64url(input)
      assert.equal(encoded.length, Math.ceil((size * 4) / 3))
      assert.deepEqual(decodeBase64url(encoded), input)
    }
  })
})

describe('decodeBase64url', () => {
  for (const [label, bytes, encoded] of BASE64URL_VECTORS) {
    it(`decodes "${encoded}" (${label}, native and fallback)`, () => {
      assert.deepEqual(decodeBase64url(encoded), bytes)
      assert.deepEqual(
        withoutNativeDecoder(() => decodeBase64url(encoded)),
        bytes,
      )
    })
  }

  it('ignores non-zero trailing bits', () => {
    assert.deepEqual(decodeBase64url('Zh'), utf8('f'))
    assert.deepEqual(decodeBase64url('Zm9'), utf8('fo'))
    assert.deepEqual(
      withoutNativeDecoder(() => decodeBase64url('Zh')),
      utf8('f'),
    )
    assert.deepEqual(
      withoutNativeDecoder(() => decodeBase64url('Zm9')),
      utf8('fo'),
    )
  })

  const invalidCases: [label: string, input: string][] = [
    ['standard base64 characters', 'Zm9v+/8'],
    ['length mod 4 === 1 (1 char)', 'Z'],
    ['length mod 4 === 1 (5 chars)', 'Zm9vY'],
    ['padding', 'Zg=='],
    ['embedded space', 'Zm 9v'],
    ['trailing newline', 'Zm9v\n'],
    ['invalid char in 2-char tail (pos 0)', '.Z'],
    ['invalid char in 2-char tail (pos 1)', 'Z.'],
    ['invalid char in 3-char tail (pos 0)', '.m9'],
    ['invalid char in 3-char tail (pos 2)', 'Zm.'],
  ]
  for (const [label, input] of invalidCases) {
    it(`throws SyntaxError for ${label}`, () => {
      assert.throws(() => decodeBase64url(input), SyntaxError)
      assert.throws(() => withoutNativeDecoder(() => decodeBase64url(input)), SyntaxError)
    })
  }

  it('throws SyntaxError for invalid characters at every quartet position', () => {
    assert.deepEqual(decodeBase64url('Zm9vZm9v'), utf8('foofoo'))
    // Low 7 bits of 'é' (0xe9) match 'i' (0x69), ensuring the high-bit check catches non-ASCII characters.
    for (const ch of ['.', '\x7f', 'é']) {
      for (let pos = 0; pos < 4; pos++) {
        const input = `Zm9v${'Zm9v'.slice(0, pos)}${ch}${'Zm9v'.slice(pos + 1)}`
        assert.throws(() => decodeBase64url(input), SyntaxError)
        assert.throws(() => withoutNativeDecoder(() => decodeBase64url(input)), SyntaxError)
      }
    }
  })

  it('validates and decodes long (>96 char) inputs on both native and fallback paths', () => {
    const prefix = 'Zm9v'.repeat(25) // 100 chars
    for (const size of [73, 74, 75, 160]) {
      const input = countingBytes(size)
      const encoded = encodeBase64url(input)
      assert.ok(encoded.length > 96)
      assert.deepEqual(decodeBase64url(encoded), input)
      assert.deepEqual(decodeCanonicalBase64url(encoded), input)
      assert.deepEqual(
        withoutNativeDecoder(() => decodeBase64url(encoded)),
        input,
      )
      assert.deepEqual(
        withoutNativeDecoder(() => decodeCanonicalBase64url(encoded)),
        input,
      )
    }

    for (const bad of [
      `${prefix}Zg==`,
      `${prefix}Zm 9v`,
      `${prefix}Zm\t9v`,
      `${prefix}Zm\n9v`,
      `${prefix}Zm\f9v`,
      `${prefix}Zm\r9v`,
      `${prefix}Zm+v`,
      `${prefix}Zm/v`,
      `${prefix}Zm.v`,
      `${prefix}Zmév`,
      `${prefix}Z`,
    ]) {
      assert.throws(() => decodeBase64url(bad), SyntaxError)
      assert.equal(decodeCanonicalBase64url(bad), undefined)
      assert.throws(() => withoutNativeDecoder(() => decodeBase64url(bad)), SyntaxError)
      assert.equal(
        withoutNativeDecoder(() => decodeCanonicalBase64url(bad)),
        undefined,
      )
    }
  })
})

describe('decodeCanonicalBase64url', () => {
  for (const [label, bytes, encoded] of BASE64URL_VECTORS) {
    it(`decodes canonical "${encoded}" (${label}, native and fallback)`, () => {
      assert.deepEqual(decodeCanonicalBase64url(encoded), bytes)
      assert.deepEqual(
        withoutNativeDecoder(() => decodeCanonicalBase64url(encoded)),
        bytes,
      )
    })
  }

  const nonCanonical: [label: string, input: string][] = [
    ['non-zero trailing bits (len % 4 === 2)', 'Zh'],
    ['non-zero trailing bits (len % 4 === 3)', 'Zm9'],
    ['highest unused bit set (len % 4 === 2)', 'Zo'],
    ['highest unused bit set (len % 4 === 3)', 'Zm-'],
    ['non-ASCII final char (len % 4 === 2)', 'Zé'],
    ['padding', 'Zg=='],
    ['standard base64 characters', '+/8'],
    ['embedded space', 'Zm 9v'],
    ['trailing newline', 'Zm9v\n'],
    ['invalid character', 'Zm9.'],
    ['impossible length', 'Zm9vY'],
  ]
  for (const [label, input] of nonCanonical) {
    it(`returns undefined for ${label}`, () => {
      assert.equal(decodeCanonicalBase64url(input), undefined)
    })
  }
})

describe('encodeHex', () => {
  const vectors: [label: string, bytes: Uint8Array, hex: string][] = [
    ['empty input', new Uint8Array(), ''],
    ['boundary byte values', Uint8Array.of(0, 1, 9, 10, 15, 16, 127, 128, 255), '0001090a0f107f80ff'],
    ['UTF-8 text', utf8('Hello - a Ā 𐀀 文 🦄'), '48656c6c6f202d206120c48020f090808020e6968720f09fa684'],
  ]
  for (const [label, bytes, hex] of vectors) {
    it(`encodes ${label} in lowercase (native and fallback)`, () => {
      assert.equal(encodeHex(bytes), hex)
      assert.equal(encodeHex(withoutNativeEncoders(bytes)), hex)
    })
  }

  it('encodes a subarray view', () => {
    assert.equal(encodeHex(Uint8Array.of(1, 0xab, 0xcd, 2).subarray(1, 3)), 'abcd')
  })
})

describe('encodeUtf8 and decodeUtf8', () => {
  it('round-trip ASCII and multi-byte Unicode', () => {
    assert.deepEqual(encodeUtf8('Hello'), Uint8Array.of(72, 101, 108, 108, 111))
    assert.equal(decodeUtf8(Uint8Array.of(72, 101, 108, 108, 111)), 'Hello')
    assert.equal(decodeUtf8(encodeUtf8('a Ā 𐀀 文 🦄')), 'a Ā 𐀀 文 🦄')
  })

  it('throw TypeError on invalid UTF-8 bytes', () => {
    assert.throws(() => decodeUtf8(Uint8Array.of(0x48, 0xff, 0x49)), TypeError)
  })

  it('preserve a leading byte-order mark', () => {
    assert.equal(decodeUtf8(Uint8Array.of(0xef, 0xbb, 0xbf, 0x41)), '\ufeffA')
  })
})

describe('timingSafeEqual', () => {
  it('compares byte arrays accurately', () => {
    assert.equal(timingSafeEqual(new Uint8Array(), new Uint8Array()), true)
    assert.equal(timingSafeEqual(Uint8Array.of(1, 2, 3), Uint8Array.of(1, 2, 3)), true)
    assert.equal(timingSafeEqual(Uint8Array.of(1, 2, 3), Uint8Array.of(1, 2, 4)), false)
    assert.equal(timingSafeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2, 3)), false)
  })
})
