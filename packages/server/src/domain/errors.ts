/**
 * Domain-level error type.
 *
 * The domain layer never builds HTTP responses; it throws `DomainError` with one
 * of the contract error codes and the route layer maps it to
 * `{ error: { code, message, details? } }`.
 */

import type { ErrorCode } from '@dsh-link/shared'

export interface DomainErrorOptions {
  details?: unknown
  cause?: unknown
}

/** An error raised by a domain use case. */
export class DomainError extends Error {
  readonly code: ErrorCode
  readonly details?: unknown

  constructor(code: ErrorCode, message: string, options: DomainErrorOptions = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'DomainError'
    this.code = code
    this.details = options.details
  }
}

/** Narrow an unknown thrown value to a `DomainError`. */
export function isDomainError(value: unknown): value is DomainError {
  return value instanceof DomainError
}

/** Throw a `DomainError` with the given code. */
export function fail(code: ErrorCode, message: string, options?: DomainErrorOptions): never {
  throw new DomainError(code, message, options)
}
