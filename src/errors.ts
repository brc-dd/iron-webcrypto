/**
 * Machine-readable failure reason for an {@link IronError}.
 *
 * - `MALFORMED`: input is not a valid ticket of the expected format, or exceeds `maxLength`.
 * - `INTEGRITY`: authentication failed (wrong key, wrong `aad`, or tampered ticket).
 * - `EXPIRED`: ticket is authentic but past its expiration window.
 * - `UNRECOGNIZED`: ticket references a key or algorithm not configured on the sealer.
 * - `DECODE`: ticket is authentic, but the codec failed to decode its payload.
 * - `ENCODE`: codec failed to encode the value, or the sealed ticket exceeds `maxLength`.
 * - `UNSUPPORTED`: runtime lacks WebCrypto or cannot run a configured primitive.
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
 * Operational error thrown when sealing or unsealing fails due to ticket, payload, or runtime issues.
 *
 * Match programmatically on {@link code}; messages are intended for humans and may change.
 * Invalid caller arguments throw `TypeError` or `RangeError` instead.
 */
export class IronError extends Error {
  override readonly name = 'IronError'
  readonly code: IronErrorCode

  constructor(code: IronErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.code = code
  }
}

/** Ensures the WebCrypto API required for sealing and unsealing is available in this runtime. */
export function assertWebCrypto(): void {
  if (!globalThis.crypto?.subtle || !globalThis.crypto.getRandomValues || !globalThis.CryptoKey) {
    throw new IronError('UNSUPPORTED', 'This runtime has no WebCrypto')
  }
}
