import { webcrypto } from 'node:crypto'

import { Crypto as PeculiarCrypto } from '@peculiar/webcrypto'

import * as Iron from '../dist/index.js'

const peculiar = new PeculiarCrypto()
const password = 'a_long_random_secret_please_change_me'

export const fromGlobal: Promise<string> = Iron.seal(crypto, { a: 1 }, password, Iron.defaults)
export const fromNodeWebcrypto: Promise<string> = Iron.seal(webcrypto, { a: 1 }, password, Iron.defaults)
export const fromPeculiar: Promise<string> = Iron.seal(peculiar, { a: 1 }, password, Iron.defaults)
export const unsealed: Promise<unknown> = Iron.unseal(peculiar, 'Fe26.2**...', { default: password }, Iron.defaults)
export const key: Promise<Iron.Key> = Iron.generateKey(peculiar, password, Iron.defaults.integrity)
export const mac: Promise<Iron.HMacResult> = Iron.hmacWithPassword(peculiar, password, Iron.defaults.integrity, 'data')
export const raw: Uint8Array = Iron.base64urlDecode(Iron.base64urlEncode(Iron.stringToBuffer('hi')))
export const text: string = Iron.bufferToString(Iron.randomBits(peculiar, 128))
