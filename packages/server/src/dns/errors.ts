import type { ErrorCode } from '@dsh-link/shared'

/**
 * Error codes reused from docs/CONTRACTS.md §1 so a route handler can copy
 * `error.code` straight into the API error body without another mapping table.
 */
export type DnsProviderErrorCode = ErrorCode

/**
 * Single error type for every DNS provider (docs/TASKS.md T3: "错误映射成统一
 * DnsProviderError{code, message}").
 *
 * `message` is always a human-readable summary that is safe to log; upstream
 * provider payloads go into `details` instead so a provider (or an ACME value)
 * cannot smuggle its own structure into a client-facing message.
 */
export class DnsProviderError extends Error {
  readonly code: DnsProviderErrorCode
  readonly details?: unknown

  constructor(code: DnsProviderErrorCode, message: string, details?: unknown) {
    super(message)
    this.name = 'DnsProviderError'
    this.code = code
    if (details !== undefined) this.details = details
  }
}

export function isDnsProviderError(value: unknown): value is DnsProviderError {
  return value instanceof DnsProviderError
}

/** Normalize any thrown value into a `DnsProviderError` (defaults to `internal`). */
export function toDnsProviderError(value: unknown): DnsProviderError {
  if (isDnsProviderError(value)) return value
  if (value instanceof Error) return new DnsProviderError('internal', value.message)
  return new DnsProviderError('internal', String(value))
}

/** Throw the given value as a `DnsProviderError` unless it already is one. */
export function rethrowDnsError(value: unknown): never {
  throw toDnsProviderError(value)
}

/** Message-only summary of an unknown thrown value, for wrapping transport errors. */
export function describeError(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}
