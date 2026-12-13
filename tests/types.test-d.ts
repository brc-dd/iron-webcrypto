import {
  type Algorithm,
  type Hash,
  json,
  type Key,
  type SealerOptions,
  type SealOptions,
  type UnsealOptions,
} from 'iron-webcrypto'
import { defaults, type password, type SealOptions as LegacyOptions } from 'iron-webcrypto/legacy'
import { ARGON2, type HASHES, PASSWORD, PBKDF2 } from './helpers.ts'

function expectType<T>(_value: T): void {}

// Public Hash union matches test HASHES list exactly.
expectType<Hash extends (typeof HASHES)[number] ? true : false>(true)
expectType<(typeof HASHES)[number] extends Hash ? true : false>(true)

// Valid configurations.
expectType<Algorithm>('chacha20-poly1305')
expectType<Algorithm>('aes-128-ctr+kmac256')
expectType<SealerOptions>({ algorithm: ['chacha20-poly1305', 'aes-256-cbc+hmac-sha3-512'] })
expectType<SealerOptions>({ algorithm: 'aes-256-gcm', ttl: 60_000, maxLength: 4096 })
expectType<Key>({ secret: new Uint8Array(32), kdf: 'hkdf-sha3-256' })
expectType<Key>({ secret: 'a password', kdf: ARGON2 })
expectType<LegacyOptions>(defaults)

// Optional properties accept explicit undefined under exactOptionalPropertyTypes.
expectType<SealerOptions>({
  algorithm: 'aes-256-gcm',
  ttl: undefined,
  aad: undefined,
  clockTolerance: undefined,
  maxLength: undefined,
  codec: undefined,
  now: undefined,
})
expectType<SealOptions>({ ttl: undefined, aad: undefined })
expectType<UnsealOptions>({ aad: undefined })
expectType<Key>({ id: undefined, secret: new Uint8Array(32), kdf: 'hkdf-sha256' })
expectType<LegacyOptions>({ ...defaults, localtimeOffsetMsec: undefined, encode: undefined, decode: undefined })
expectType<password.Secret>({ id: undefined, secret: PASSWORD })
expectType<password.Specific>({ id: undefined, encryption: PASSWORD, integrity: PASSWORD })

// Legacy localtimeOffsetMsec is optional on SealOptions but concrete number on defaults.
const { localtimeOffsetMsec: _offset, ...withoutOffset } = defaults
expectType<LegacyOptions>(withoutOffset)
expectType<number>(defaults.localtimeOffsetMsec)

// Invalid configurations rejected at compile time.
// @ts-expect-error unauthenticated cipher requires a MAC
expectType<Algorithm>('aes-256-cbc')
// @ts-expect-error AEAD takes no suffix
expectType<Algorithm>('aes-256-gcm+commit')
// @ts-expect-error algorithm is required
expectType<SealerOptions>({})
// @ts-expect-error algorithm list must be non-empty
expectType<SealerOptions>({ algorithm: [] })
// @ts-expect-error maxLength must be a number
expectType<SealerOptions>({ algorithm: 'aes-256-gcm', maxLength: '4096' })
// @ts-expect-error password KDF requires an options object
expectType<Key>({ secret: 'a password', kdf: 'pbkdf2-sha256' })
// @ts-expect-error ticketKdf must be an HKDF
expectType<Key>({ secret: 'a password', kdf: { ...PBKDF2, ticketKdf: 'pbkdf2-sha256' } })
// @ts-expect-error default codec is readonly
json.decode = () => 1
// @ts-expect-error legacy defaults are readonly
defaults.ttl = 1
// @ts-expect-error ttl and timestampSkewSec are required on LegacyOptions
expectType<LegacyOptions>({ encryption: defaults.encryption, integrity: defaults.integrity })
