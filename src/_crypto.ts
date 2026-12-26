type U8 = ReturnType<Uint8Array['slice']>
type Bytes = U8 | ArrayBuffer
type Password = 'PBKDF2' | { name: 'PBKDF2' }
type Pbkdf2 = { name: 'PBKDF2'; hash: 'SHA-1'; salt: U8; iterations: number }
export type Aes = { name: 'AES-CBC'; length: 256 } | { name: 'AES-CTR'; length: 128 }
export type Hmac = { name: 'HMAC'; hash: 'SHA-256'; length: 256 }
export type Cipher = { name: 'AES-CBC'; iv: U8 } | { name: 'AES-CTR'; counter: U8; length: 128 }
type Mac = 'HMAC' | { name: 'HMAC' }
export type Usage = 'encrypt' | 'decrypt' | 'sign' | 'verify'

export interface _Crypto<K = object> {
  readonly subtle: _SubtleCrypto<K>
  getRandomValues<T extends U8>(array: T): T
}

export interface _SubtleCrypto<K = object> {
  importKey(
    format: 'raw',
    data: Bytes,
    algorithm: Password | Aes | Hmac,
    extractable: false,
    usages: (Usage | 'deriveKey')[],
  ): Promise<K>
  deriveKey(params: Pbkdf2, password: K, target: Aes | Hmac, extractable: false, usages: Usage[]): Promise<K>
  encrypt(params: Cipher, key: K, data: Bytes): Promise<ArrayBuffer>
  decrypt(params: Cipher, key: K, data: Bytes): Promise<ArrayBuffer>
  sign(algorithm: Mac, key: K, data: Bytes): Promise<ArrayBuffer>
  verify(algorithm: Mac, key: K, signature: Bytes, data: Bytes): Promise<boolean>
}
