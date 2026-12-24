import * as Iron from 'iron-webcrypto'

declare const pass: Iron.Password
declare const hash: Iron.password.Hash
declare const encKey: Iron.Key<Iron.EncryptionAlgorithm>
declare const intKey: Iron.Key<Iron.IntegrityAlgorithm>

export const sealed: Promise<string> = Iron.seal({ a: 1 }, pass, Iron.defaults)
export const unsealed: Promise<unknown> = Iron.unseal('Fe26.2**...', hash, Iron.defaults)
export const gEnc: Promise<Iron.Key<Iron.EncryptionAlgorithm>> = Iron.generateKey(pass, Iron.defaults.encryption)
export const gInt: Promise<Iron.Key<Iron.IntegrityAlgorithm>> = Iron.generateKey(pass, Iron.defaults.integrity)
export const hmac: Promise<Iron.HmacResult> = Iron.hmacWithPassword(pass, Iron.defaults.integrity, 'data')
export const compatHmac: Promise<Iron.HMacResult> = hmac
export const ivs: [Uint8Array<ArrayBuffer>, undefined] = [encKey.iv, intKey.iv]
