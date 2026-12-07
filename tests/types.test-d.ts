import type { Algorithm, Hash, Key, SealerOptions } from 'iron-webcrypto'
import { defaults, type SealOptions } from 'iron-webcrypto/legacy'
import type { ALGORITHMS, HASHES } from './helpers.ts'

function is<T>(_value: T): void {}

const PBKDF2 = { name: 'pbkdf2-sha256', salt: 'salt', iterations: 1 } as const
const ARGON2 = { name: 'argon2id', salt: 'salt', memory: 8, passes: 1, parallelism: 1 } as const

// The lists that the tests run over hold every member of the public unions, and nothing else.
is<Algorithm extends (typeof ALGORITHMS)[number] ? true : false>(true)
is<(typeof ALGORITHMS)[number] extends Algorithm ? true : false>(true)
is<Hash extends (typeof HASHES)[number] ? true : false>(true)

is<Algorithm>('aes-256-gcm+commit')
is<Algorithm>('aes-128-ctr+kmac256')
is<SealerOptions>({ algorithm: ['chacha20-poly1305', 'aes-256-cbc+hmac-sha3-512'] })
is<SealerOptions>({ algorithm: 'aes-256-gcm', ttl: undefined, aad: undefined, codec: undefined })
is<Key>({ secret: new Uint8Array(32), kdf: 'hkdf-sha3-256' })
is<Key>({ id: undefined, secret: 'a password', kdf: { ...ARGON2, ticketKdf: 'hkdf-sha256' } })
is<SealOptions>(defaults)

// @ts-expect-error A cipher needs a MAC.
is<Algorithm>('aes-256-cbc')
// @ts-expect-error Commitment is for an AEAD.
is<Algorithm>('aes-256-cbc+hmac-sha256+commit')
// @ts-expect-error A sealer needs an algorithm.
is<SealerOptions>({})
// @ts-expect-error The list of algorithms must not be empty.
is<SealerOptions>({ algorithm: [] })
// @ts-expect-error A password KDF needs its settings.
is<Key>({ secret: 'a password', kdf: 'pbkdf2-sha256' })
// @ts-expect-error The ticket KDF of a password KDF is an HKDF.
is<Key>({ secret: 'a password', kdf: { ...PBKDF2, ticketKdf: 'pbkdf2-sha256' } })
// @ts-expect-error The legacy defaults are read-only.
defaults.ttl = 1
