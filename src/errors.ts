/**
 * What went wrong:
 *
 * - `OPTIONS`: a key or an option is invalid.
 * - `UNSUPPORTED`: this runtime cannot run a configured algorithm or KDF.
 * - `ENCODE`: the codec could not encode the value.
 * - `MALFORMED`: the text is not a ticket of the expected format.
 * - `ALGORITHM`: the ticket names an algorithm that the sealer does not accept.
 * - `UNKNOWN_KEY`: the ticket names a key that the sealer does not have.
 * - `INTEGRITY`: the ticket failed authentication. The key or the `aad` is wrong, or the ticket was altered.
 * - `EXPIRED`: the ticket is authentic and past its expiration.
 * - `DECODE`: the ticket is authentic and the codec could not decode its payload.
 */
export type IronErrorCode =
  | 'OPTIONS'
  | 'UNSUPPORTED'
  | 'ENCODE'
  | 'MALFORMED'
  | 'ALGORITHM'
  | 'UNKNOWN_KEY'
  | 'INTEGRITY'
  | 'EXPIRED'
  | 'DECODE'

/** The error a sealer rejects with. Match on `code`: the message is for people and may change. */
export class IronError extends Error {
  override readonly name = 'IronError'
  readonly code: IronErrorCode

  constructor(code: IronErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.code = code
  }
}
