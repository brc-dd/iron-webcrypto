/**
 * Error codes attached to {@link IronError.code}.
 *
 * Unsealing failures:
 * - `MALFORMED`: Input is not a valid ticket of this format or exceeds `maxLength`.
 * - `UNRECOGNIZED`: Ticket references a key ID or algorithm not configured on the sealer.
 * - `INTEGRITY`: Ticket failed authentication (tampered ticket, wrong key/KDF, wrong `aad`, or crypto failure).
 * - `EXPIRED`: Ticket is authentic but past its expiration plus `clockTolerance`.
 * - `DECODE`: Ticket is authentic and unexpired, but payload decoding failed.
 *
 * Configuration and sealing failures:
 * - `ENCODE`: Payload encoding failed or the resulting ticket exceeds `maxLength`.
 * - `UNSUPPORTED`: WebCrypto is unavailable or does not support a requested algorithm or KDF.
 */
export type IronErrorCode =
  | 'MALFORMED'
  | 'INTEGRITY'
  | 'EXPIRED'
  | 'UNRECOGNIZED'
  | 'DECODE'
  | 'ENCODE'
  | 'UNSUPPORTED'

/**
 * Operational error thrown by `iron-webcrypto` and `iron-webcrypto/legacy`.
 *
 * Invalid caller arguments throw `TypeError` or `RangeError` instead. Match on {@link code} rather than `message`
 * (except for `iron-webcrypto/legacy`, which preserves `@hapi/iron` error messages).
 *
 * `ENCODE`, `DECODE`, and `UNSUPPORTED` may carry a `cause` from the codec or WebCrypto; avoid exposing `cause` to
 * untrusted clients. `INTEGRITY` never carries a `cause`.
 *
 * @example
 * ```ts
 * try {
 *   return await sealer.unseal(ticket)
 * } catch (error) {
 *   if (!(error instanceof IronError)) throw error // a bug, not a bad ticket
 *   console.warn(error.code, error.message)
 * }
 * ```
 */
export class IronError extends Error {
  /** Always `'IronError'`. */
  override readonly name = 'IronError'
  /** Machine-readable failure category. */
  readonly code: IronErrorCode

  /** Creates a new `IronError`. */
  constructor(code: IronErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.code = code
  }
}

/** Ensures the global WebCrypto primitives required by this package are available. */
export function assertWebCrypto(): void {
  if (!globalThis.crypto?.subtle || !globalThis.crypto.getRandomValues || !globalThis.CryptoKey) {
    throw new IronError('UNSUPPORTED', 'WebCrypto API is not available')
  }
}
