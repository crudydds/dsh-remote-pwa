import { normalizeGlobalUnicastIPv6 } from '@dsh-link/shared'
import { DnsProviderError } from './errors.js'

/**
 * Record naming and value validation — the part that decides *which* record a
 * write touches, so it is paranoid on purpose:
 *
 * - a name outside `DSH_BASE_DOMAIN` is rejected rather than written somewhere
 *   else in the account (a cross-zone write is a takeover-grade bug);
 * - an AAAA value that is not global unicast is rejected here as well, on top
 *   of the domain-layer check required by docs/CONTRACTS.md §2.3.
 */

const LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/
const MAX_FQDN_LENGTH = 253

/** ACME DNS-01 owner label, docs/CONTRACTS.md §4. */
export const ACME_CHALLENGE_PREFIX = '_acme-challenge'

/** AAAA / TXT record TTL bounds. Providers clamp further (see `minTtl`). */
export const MIN_TTL_SECONDS = 1
export const MAX_TTL_SECONDS = 604_800

/**
 * Lowercase, strip one trailing dot, and validate every label.
 *
 * Returns the normalized name; throws `invalid_request` on anything that could
 * address an unintended record.
 */
export function normalizeFqdn(value: string): string {
  if (typeof value !== 'string') {
    throw new DnsProviderError('invalid_request', 'fqdn must be a string')
  }
  let name = value.trim().toLowerCase()
  if (name.endsWith('.')) name = name.slice(0, -1)
  if (name.length === 0 || name.length > MAX_FQDN_LENGTH) {
    throw new DnsProviderError('invalid_request', `invalid fqdn: ${JSON.stringify(value)}`)
  }
  for (const label of name.split('.')) {
    if (!LABEL_RE.test(label)) {
      throw new DnsProviderError('invalid_request', `invalid fqdn label: ${JSON.stringify(label)}`)
    }
  }
  return name
}

export interface FqdnParts {
  /** The zone (main domain) the record lives in, e.g. `dsh.example.com`. */
  zone: string
  /**
   * The record name relative to the zone, e.g. `abc123`, or `''` when the fqdn
   * *is* the zone. Providers render `''` as `@` (DNSPod) or `@` (Aliyun).
   */
  rr: string
}

/**
 * Split `fqdn` into `{ zone, rr }` against the configured base domain.
 *
 * Throws when `fqdn` is not the base domain or a direct/indirect child of it.
 */
export function splitFqdn(fqdn: string, baseDomain: string): FqdnParts {
  const name = normalizeFqdn(fqdn)
  const zone = normalizeFqdn(baseDomain)
  if (name === zone) return { zone, rr: '' }
  const suffix = `.${zone}`
  if (!name.endsWith(suffix)) {
    throw new DnsProviderError(
      'invalid_request',
      `fqdn ${name} is outside the configured base domain ${zone}`,
    )
  }
  return { zone, rr: name.slice(0, -suffix.length) }
}

/**
 * The TXT owner name for an ACME challenge: `_acme-challenge.<fqdn>`
 * (docs/CONTRACTS.md §4).
 *
 * Already-prefixed input is passed through unchanged, so callers that pass
 * either `abc123.dsh.example.com` or `_acme-challenge.abc123.dsh.example.com`
 * address the same record instead of doubling the label.
 */
export function txtOwnerName(fqdn: string): string {
  const name = normalizeFqdn(fqdn)
  if (name === ACME_CHALLENGE_PREFIX || name.startsWith(`${ACME_CHALLENGE_PREFIX}.`)) return name
  return `${ACME_CHALLENGE_PREFIX}.${name}`
}

/** TXT record name relative to `baseDomain`, e.g. `_acme-challenge.abc123`. */
export function splitTxtOwner(fqdn: string, baseDomain: string): FqdnParts {
  return splitFqdn(txtOwnerName(fqdn), baseDomain)
}

/**
 * Canonicalize and validate an AAAA value.
 *
 * `normalizeGlobalUnicastIPv6` returns `null` for loopback, link-local, ULA,
 * multicast, documentation prefixes and malformed input, so a bad value can
 * never reach a provider.
 */
export function normalizeAaaaValue(ipv6: string): string {
  const normalized = normalizeGlobalUnicastIPv6(ipv6)
  if (normalized === null) {
    throw new DnsProviderError(
      'invalid_request',
      `AAAA value ${JSON.stringify(ipv6)} is not a global unicast IPv6 address`,
    )
  }
  return normalized
}

/** Integer TTL within DNS bounds; provider floors are applied by the adapters. */
export function assertTtl(ttl: number): number {
  if (!Number.isInteger(ttl) || ttl < MIN_TTL_SECONDS || ttl > MAX_TTL_SECONDS) {
    throw new DnsProviderError('invalid_request', `invalid TTL: ${String(ttl)}`)
  }
  return ttl
}

/** Deduplicate ACME values while keeping their original order. */
export function uniqueValues(values: readonly string[]): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const value of values) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new DnsProviderError('invalid_request', 'TXT values must be non-empty strings')
    }
    // A DNS TXT character-string is length-prefixed with one octet.
    if (value.length > 255) {
      throw new DnsProviderError('invalid_request', 'TXT values must be at most 255 characters')
    }
    if (seen.has(value)) continue
    seen.add(value)
    out.push(value)
  }
  return out
}
