import {
  type Aad,
  type Algorithm,
  type Argon2Options,
  type Codec,
  type createSealer,
  type Hash,
  IronError,
  json,
  type Key,
  type Sealer,
  type SealerOptions,
  type SealOptions,
  type UnsealOptions,
} from 'iron-webcrypto'
import {
  defaults,
  type EncryptionAlgorithm,
  type IntegrityAlgorithm,
  type password,
  type SealOptions as LegacyOptions,
  type seal,
  type unseal,
} from 'iron-webcrypto/legacy'

import { ARGON2, type HASHES, PASSWORD, PBKDF2 } from './helpers.ts'

function expectType<T>(_value: T): void {}

// Keep Hash, Argon2, and legacy algorithm unions aligned.
type Equals<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
expectType<Equals<Hash, (typeof HASHES)[number]>>(true)
expectType<Equals<Argon2Options['name'], 'argon2d' | 'argon2i' | 'argon2id'>>(true)
expectType<Equals<EncryptionAlgorithm, 'aes-128-ctr' | 'aes-256-cbc'>>(true)
expectType<Equals<IntegrityAlgorithm, 'sha256'>>(true)

// Public return and input types must never leak `any`.
type IsAny<T> = 0 extends 1 & T ? true : false
expectType<IsAny<Awaited<ReturnType<Sealer['unseal']>>>>(false)
expectType<IsAny<Awaited<ReturnType<typeof unseal>>>>(false)
expectType<IsAny<Aad>>(false)

// Valid usage
expectType<Algorithm>('chacha20-poly1305')
expectType<Algorithm>('aes-128-ctr+kmac256')
expectType<SealerOptions>({ algorithm: ['chacha20-poly1305', 'aes-256-cbc+hmac-sha3-512'] })
expectType<SealerOptions>({ algorithm: 'aes-256-gcm', ttl: 60_000, maxLength: 4096 })
expectType<Key>({ secret: new Uint8Array(32), kdf: 'hkdf-sha3-256' })
expectType<Key>({ secret: 'a passphrase', kdf: ARGON2 })
expectType<LegacyOptions>(defaults)

// Optional properties accept explicit `undefined` under exactOptionalPropertyTypes.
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
expectType<password.Hash>({ k1: PASSWORD })

// Built-in json codec round-trips without widening, stays assignable to Codec, and IronError accepts `{ cause }`.
expectType<Codec>(json)
expectType<unknown>(json.decode(json.encode({ user: 42 })))
expectType<IronError>(new IronError('ENCODE', 'failed', { cause: new Error('boom') }))

// Legacy password.Hash value type matches seal's password parameter without an explicit `| undefined`,
// while unseal also accepts key maps containing optional `undefined` entries.
declare const legacyPassword: password.Hash[string]
declare const legacySeal: typeof seal
declare const legacyUnseal: typeof unseal
declare const maybePrevious: string | undefined
expectType<Promise<string>>(legacySeal({}, legacyPassword, defaults))
expectType<Promise<unknown>>(legacyUnseal('', { current: PASSWORD, previous: maybePrevious }, defaults))

// Legacy localtimeOffsetMsec is optional on SealOptions and required as number on defaults.
const { localtimeOffsetMsec: _offset, ...withoutOffset } = defaults
expectType<LegacyOptions>(withoutOffset)
expectType<number>(defaults.localtimeOffsetMsec)

// Invalid usage rejected at compile time
// @ts-expect-error cipher requires a MAC
expectType<Algorithm>('aes-256-cbc')
// @ts-expect-error sha1 is not supported in Fe26.3
expectType<Hash>('sha1')
// @ts-expect-error hmac-sha1 is not supported in Fe26.3
expectType<Algorithm>('aes-256-cbc+hmac-sha1')
// @ts-expect-error hkdf-sha1 is not supported in Fe26.3
expectType<Key>({ secret: 'a passphrase', kdf: 'hkdf-sha1' })
// @ts-expect-error AEAD cannot take a suffix
expectType<Algorithm>('aes-256-gcm+hmac-sha256')
// @ts-expect-error algorithm is required
expectType<SealerOptions>({})
// @ts-expect-error algorithm list must be non-empty
expectType<SealerOptions>({ algorithm: [] })
// @ts-expect-error key list must be non-empty
expectType<Parameters<typeof createSealer>[0]>([])
// @ts-expect-error ttl must be a number
expectType<SealerOptions>({ algorithm: 'aes-256-gcm', ttl: '1h' })
// @ts-expect-error maxLength must be a number
expectType<SealerOptions>({ algorithm: 'aes-256-gcm', maxLength: '4096' })
// @ts-expect-error passphrase KDF requires options object
expectType<Key>({ secret: 'a passphrase', kdf: 'pbkdf2-sha256' })
// @ts-expect-error ticketKdf must be an HKDF name
expectType<Key>({ secret: 'a passphrase', kdf: { ...PBKDF2, ticketKdf: 'pbkdf2-sha256' } })
// @ts-expect-error json codec is readonly
json.decode = () => 1
// @ts-expect-error legacy defaults are readonly
defaults.ttl = 1
// @ts-expect-error legacy ttl and timestampSkewSec are required
expectType<LegacyOptions>({ encryption: defaults.encryption, integrity: defaults.integrity })
