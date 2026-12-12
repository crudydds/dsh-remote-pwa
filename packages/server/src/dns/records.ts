import { DnsProviderError } from './errors.js'

/**
 * Small pieces of record bookkeeping shared by the two real adapters.
 *
 * Both providers agree on one invariant: a name has either the desired AAAA
 * value or not, and duplicate records for the same value are a bug we clean up
 * rather than propagate (a duplicated AAAA makes the name answer round-robin
 * with a stale address).
 */

/** Minimum shape both providers' record structs satisfy. */
export interface ProviderRecord {
  recordId: string
  value: string
  ttl: number
}

/** Split records into "value already correct" (case-insensitive) and "differs". */
export function partitionByValue<T extends ProviderRecord>(
  records: readonly T[],
  value: string,
): { matching: T[]; others: T[] } {
  const wanted = value.toLowerCase()
  const matching: T[] = []
  const others: T[] = []
  for (const record of records) {
    if (record.value.toLowerCase() === wanted) matching.push(record)
    else others.push(record)
  }
  return { matching, others }
}

/** Clamp a validated TTL into the provider's accepted range. */
export function clampTtl(ttl: number, min: number, max: number): number {
  return Math.min(Math.max(ttl, min), max)
}

/** Config assertions: a provider must not be built with empty credentials. */
export function assertCredential(value: string | undefined, name: string): asserts value is string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new DnsProviderError('invalid_request', `${name} is required for this DNS provider`)
  }
}

/** Assert an integer TTL range pair for the constructor. */
export function assertTtlRange(min: number, max: number): void {
  if (!Number.isInteger(min) || !Number.isInteger(max) || min < 1 || min > max) {
    throw new DnsProviderError('invalid_request', 'invalid TTL bounds')
  }
}
