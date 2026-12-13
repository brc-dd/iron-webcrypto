// Directly exercises internal encoding helpers, including the pure-JS fallbacks used on Node 22 & 24.
import { assertEquals, assertStrictEquals, assertThrows } from '@std/assert'
import { describe, it } from 'cross-bdd'
import {
  concat,
  decodeBase64url,
  decodeCanonicalBase64url,
  decodeUtf8,
  encodeBase64url,
  encodeHex,
  encodeUtf8,
} from '../src/encoding.ts'
import { countingBytes, utf8 } from './helpers.ts'

// RFC 4648 base64url vectors plus Unicode & alphabet-edge cases.
const BASE64URL_VECTORS: [label: string, bytes: Uint8Array, encoded: string][] = [
  ['empty input', new Uint8Array(), ''],
  ['"f"', utf8('f'), 'Zg'],
  ['"fo"', utf8('fo'), 'Zm8'],
  ['"foo"', utf8('foo'), 'Zm9v'],
  ['"foob"', utf8('foob'), 'Zm9vYg'],
  ['"fooba"', utf8('fooba'), 'Zm9vYmE'],
  ['"foobar"', utf8('foobar'), 'Zm9vYmFy'],
  ['"Hello"', utf8('Hello'), 'SGVsbG8'],
  ['bytes using "-" and "_"', Uint8Array.of(251, 255), '-_8'],
  ['non-ASCII UTF-8', utf8('a Ā 𐀀 文 🦄'), 'YSDEgCDwkICAIOaWhyDwn6aE'],
  ['"?" and "_" in text', utf8('subjects?_d=1 🦄'), 'c3ViamVjdHM_X2Q9MSDwn6aE'],
]

describe('encodeBase64url', () => {
  for (const [label, bytes, encoded] of BASE64URL_VECTORS) {
    it(`encodes ${label} as "${encoded}"`, () => {
      assertStrictEquals(encodeBase64url(bytes), encoded)
    })
  }

  it('encodes a subarray view', () => {
    assertStrictEquals(encodeBase64url(Uint8Array.of(0, 102, 111, 111, 0).subarray(1, 4)), 'Zm9v')
  })

  it('round-trips large buffers across 64 KiB boundaries up to 200 KB', () => {
    for (const size of [65_534, 65_535, 65_536, 131_068, 131_069, 131_070, 131_071, 200_000]) {
      const input = countingBytes(size)
      const encoded = encodeBase64url(input)
      assertStrictEquals(encoded.length, Math.ceil((size * 4) / 3))
      assertEquals(decodeBase64url(encoded), input)
    }
  })
})

describe('decodeBase64url', () => {
  for (const [label, bytes, encoded] of BASE64URL_VECTORS) {
    it(`decodes "${encoded}" (${label})`, () => {
      assertEquals(decodeBase64url(encoded), bytes)
    })
  }

  it('ignores non-zero trailing unused bits', () => {
    assertEquals(decodeBase64url('Zh'), utf8('f'))
    assertEquals(decodeBase64url('Zm9'), utf8('fo'))
  })

  const invalidCases: [label: string, input: string][] = [
    ['standard base64 alphabet', 'Zm9v+/8'],
    ['length 1', 'Z'],
    ['length 5 (mod 4 === 1)', 'Zm9vY'],
  ]
  for (const [label, input] of invalidCases) {
    it(`throws SyntaxError for ${label}`, () => {
      assertThrows(() => decodeBase64url(input), SyntaxError)
    })
  }

  it('throws SyntaxError for invalid characters in any position of a 4-char group', () => {
    assertEquals(decodeBase64url('Zm9vZm9v'), utf8('foofoo'))
    // 'é' (0xE9) shares low 7 bits with 'i' (0x69), testing non-ASCII masking.
    for (const badChar of ['.', 'é']) {
      for (let pos = 0; pos < 4; pos++) {
        const input = `Zm9v${'Zm9v'.slice(0, pos)}${badChar}${'Zm9v'.slice(pos + 1)}`
        assertThrows(() => decodeBase64url(input), SyntaxError)
      }
    }
  })
})

describe('decodeCanonicalBase64url', () => {
  for (const [label, bytes, encoded] of BASE64URL_VECTORS) {
    it(`decodes canonical "${encoded}" (${label})`, () => {
      assertEquals(decodeCanonicalBase64url(encoded), bytes)
    })
  }

  const nonCanonical: [label: string, input: string][] = [
    ['non-zero trailing bits', 'Zh'],
    ['padding', 'Zg=='],
    ['standard base64 alphabet', '+/8'],
    ['internal whitespace', 'Zm 9v'],
    ['trailing newline', 'Zm9v\n'],
    ['invalid character', 'Zm9.'],
    ['impossible length', 'Zm9vY'],
  ]
  for (const [label, input] of nonCanonical) {
    it(`returns undefined for ${label}`, () => {
      assertStrictEquals(decodeCanonicalBase64url(input), undefined)
    })
  }
})

describe('encodeHex', () => {
  const vectors: [label: string, bytes: Uint8Array, hex: string][] = [
    ['empty input', new Uint8Array(), ''],
    ['boundary bytes', Uint8Array.of(0, 1, 9, 10, 15, 16, 127, 128, 255), '0001090a0f107f80ff'],
    ['UTF-8 text', utf8('Hello - a Ā 𐀀 文 🦄'), '48656c6c6f202d206120c48020f090808020e6968720f09fa684'],
  ]
  for (const [label, bytes, hex] of vectors) {
    it(`encodes ${label} as lowercase hex`, () => {
      assertStrictEquals(encodeHex(bytes), hex)
    })
  }

  it('encodes a subarray view', () => {
    assertStrictEquals(encodeHex(Uint8Array.of(1, 0xab, 0xcd, 2).subarray(1, 3)), 'abcd')
  })
})

describe('concat', () => {
  it('joins multiple chunks in order', () => {
    assertEquals(
      concat(Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5, 6), Uint8Array.of(7, 8, 9)),
      Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9),
    )
  })

  it('handles zero chunks and empty chunks', () => {
    assertEquals(concat(), new Uint8Array())
    assertEquals(concat(new Uint8Array(), Uint8Array.of(1), new Uint8Array(), Uint8Array.of(2)), Uint8Array.of(1, 2))
  })

  it('copies subarray views into an independent buffer', () => {
    const src = Uint8Array.of(9, 1, 2, 9, 3, 9)
    const out = concat(src.subarray(1, 3), src.subarray(4, 5))
    assertEquals(out, Uint8Array.of(1, 2, 3))
    out[0] = 99
    assertEquals(src[1], 1)
    assertStrictEquals(out.byteLength, out.buffer.byteLength)
  })
})

describe('encodeUtf8 / decodeUtf8', () => {
  it('round-trips ASCII and Unicode text', () => {
    assertEquals(encodeUtf8('Hello'), Uint8Array.of(72, 101, 108, 108, 111))
    assertStrictEquals(decodeUtf8(Uint8Array.of(72, 101, 108, 108, 111)), 'Hello')
    assertStrictEquals(decodeUtf8(encodeUtf8('a Ā 𐀀 文 🦄')), 'a Ā 𐀀 文 🦄')
  })

  it('throws TypeError on invalid UTF-8 bytes', () => {
    assertThrows(() => decodeUtf8(Uint8Array.of(0x48, 0xff, 0x49)), TypeError)
  })

  it('preserves a leading UTF-8 BOM', () => {
    assertStrictEquals(decodeUtf8(Uint8Array.of(0xef, 0xbb, 0xbf, 0x41)), '\ufeffA')
  })
})
