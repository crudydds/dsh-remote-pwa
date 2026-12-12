/**
 * Hosts — domain rules (address reporting, certificates, ACME, probes, status).
 *
 * Contract §2.3. The device token is scoped to its own `hostId`: a token for
 * host A can never touch host B.
 */

import { normalizeGlobalUnicastIPv6 } from '@dsh-link/shared'

import { sha256Hex } from './crypto.js'
import type { DomainContext } from './context.js'
import { DomainError } from './errors.js'
import { RATE_LIMITS, RATE_LIMIT_BUCKETS } from './rate-limit.js'

/** Result of an address report. */
export interface AddressUpdateResult {
  changed: boolean
  fqdn: string
  ttl: number
  /** Null when no AAAA record is written (§15.3, `DNS_PROVIDER=none`). */
  dnsUpdatedAt: string | null
}

/**
 * Whether the server owns a DNS zone at all.
 *
 * §15: hosts are reached by IPv6 directly, so `DNS_PROVIDER=none` (the
 * `NullDnsProvider`) — or no provider injected — must produce no network write
 * and report `dnsUpdatedAt: null`.
 */
export function isDnsDisabled(ctx: DomainContext): boolean {
  return ctx.dns === undefined || ctx.dns.name === 'none'
}

/**
 * Resolve the host a device token belongs to.
 *
 * A token for an unknown or deleted host is `not_found`; the caller must not
 * distinguish it from a host that does not exist.
 */
export async function resolveHostByToken(
  ctx: DomainContext,
  input: { token: string },
): Promise<{ hostId: string; subdomain: string; fqdn: string; ipv6: string | null; port: number | null }> {
  const host = await ctx.repos.hosts.findByTokenHash(sha256Hex(input.token))
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  return {
    hostId: host.id,
    subdomain: host.subdomain,
    fqdn: host.fqdn,
    ipv6: host.ipv6,
    port: host.port,
  }
}

/**
 * Assert that a token may act on a host.
 *
 * Cross-host access is a `not_found` (contract §2.3: "cross host is always 404").
 */
export async function assertHostScope(
  ctx: DomainContext,
  input: { token: string; hostId: string },
): Promise<void> {
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host || host.tokenHash !== sha256Hex(input.token)) {
    throw new DomainError('not_found', 'host not found')
  }
}

/**
 * Report the host's IPv6 address and port.
 *
 * The address must be a global unicast address (2000::/3); loopback, link
 * local, ULA, multicast, documentation and unspecified addresses are rejected.
 * Reporting the same address twice is idempotent: `changed` is `false` but the
 * last-seen timestamp is refreshed.
 */
export async function reportHostAddress(
  ctx: DomainContext,
  input: {
    hostId: string
    token: string
    ipv6: string
    port: number
    sourceIp?: string | null
  },
): Promise<AddressUpdateResult> {
  await assertHostScope(ctx, { token: input.token, hostId: input.hostId })
  const normalized = normalizeGlobalUnicastIPv6(input.ipv6)
  if (normalized === null) {
    throw new DomainError('invalid_request', 'ipv6 must be a global unicast address')
  }
  if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
    throw new DomainError('invalid_request', 'port must be between 1 and 65535')
  }

  // Contract §1 / §9.5: address reports are limited per host, in the domain.
  // Only well-formed reports consume budget.
  if (ctx.rateLimiter) {
    const { limit, windowMs } = RATE_LIMITS.addressReport
    const allowed = await ctx.rateLimiter.consume(
      RATE_LIMIT_BUCKETS.addressReport,
      input.hostId,
      limit,
      windowMs,
    )
    if (!allowed) {
      throw new DomainError('rate_limited', 'too many address reports for this host')
    }
  }

  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  const now = new Date(ctx.clock.now())
  const changed = host.ipv6 !== normalized || host.port !== input.port

  if (!changed) {
    await ctx.repos.hosts.touchLastSeen(host.id, now)
    return {
      changed: false,
      fqdn: host.fqdn,
      ttl: ctx.dnsTtl,
      dnsUpdatedAt: isDnsDisabled(ctx) ? null : now.toISOString(),
    }
  }

  await ctx.repos.hosts.updateAddress(host.id, normalized, input.port, now)

  if (ctx.dns && !isDnsDisabled(ctx)) {
    await ctx.dns.upsertAaaa(host.fqdn, normalized, ctx.dnsTtl)
  }

  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: host.id,
    hostId: host.id,
    action: 'host.address_change',
    detail: { ipv6: normalized, port: input.port, changed: true, previousIpv6: host.ipv6 },
    sourceIp: input.sourceIp ?? null,
  })
  ctx.logger.info('host address changed', { hostId: host.id, ipv6: normalized, port: input.port })

  return {
    changed: true,
    fqdn: host.fqdn,
    ttl: ctx.dnsTtl,
    dnsUpdatedAt: isDnsDisabled(ctx) ? null : now.toISOString(),
  }
}

/** Update the certificate validity window of a host. */
export async function updateHostCertificate(
  ctx: DomainContext,
  input: {
    hostId: string
    token: string
    notBefore: Date
    notAfter: Date
    /** §15: local CA certificate (PEM) to hand out through `GET .../ca.pem`. */
    caPem?: string | undefined
    sourceIp?: string | null
  },
): Promise<void> {
  await assertHostScope(ctx, { token: input.token, hostId: input.hostId })
  if (input.notAfter.getTime() <= input.notBefore.getTime()) {
    throw new DomainError('invalid_request', 'notAfter must be after notBefore')
  }
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  await ctx.repos.hosts.updateCertificate(
    host.id,
    input.notBefore,
    input.notAfter,
    input.caPem,
  )
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: host.id,
    hostId: host.id,
    action: 'host.cert_update',
    detail: { notBefore: input.notBefore.toISOString(), notAfter: input.notAfter.toISOString() },
    sourceIp: input.sourceIp ?? null,
  })
}

/** Set the ACME challenge values of a host and write them through DNS. */
export async function setAcmeChallenge(
  ctx: DomainContext,
  input: {
    hostId: string
    token: string
    values: readonly string[]
    sourceIp?: string | null
  },
): Promise<{ visible: true; nameservers: string[] }> {
  await assertHostScope(ctx, { token: input.token, hostId: input.hostId })
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  await ctx.repos.acmeChallenges.replace(host.id, input.values)
  if (ctx.dns) {
    await ctx.dns.setTxt(host.fqdn, [...input.values])
  }
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: host.id,
    hostId: host.id,
    action: 'host.acme_txt_set',
    detail: { values: [...input.values] },
    sourceIp: input.sourceIp ?? null,
  })
  return { visible: true, nameservers: [] }
}

/** Clear the ACME challenge values of a host. */
export async function clearAcmeChallenge(
  ctx: DomainContext,
  input: { hostId: string; token: string; sourceIp?: string | null },
): Promise<void> {
  await assertHostScope(ctx, { token: input.token, hostId: input.hostId })
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  await ctx.repos.acmeChallenges.deleteByHost(host.id)
  if (ctx.dns) {
    await ctx.dns.clearTxt(host.fqdn)
  }
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: host.id,
    hostId: host.id,
    action: 'host.acme_txt_clear',
    detail: {},
    sourceIp: input.sourceIp ?? null,
  })
}

/** Store a probe result for a host. */
export async function recordProbe(
  ctx: DomainContext,
  input: {
    hostId: string
    token: string
    result: unknown
    sourceIp?: string | null
  },
): Promise<void> {
  await assertHostScope(ctx, { token: input.token, hostId: input.hostId })
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  await ctx.repos.hosts.updateProbeStatus(host.id, input.result)
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: host.id,
    hostId: host.id,
    action: 'host.probe',
    detail: { result: input.result },
    sourceIp: input.sourceIp ?? null,
  })
}

/** Delete a host: the DNS record goes away, the token is revoked. */
export async function deleteHost(
  ctx: DomainContext,
  input: { hostId: string; token?: string; deviceId?: string; sourceIp?: string | null },
): Promise<void> {
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  if (input.token !== undefined) {
    if (host.tokenHash !== sha256Hex(input.token)) {
      throw new DomainError('not_found', 'host not found')
    }
  } else if (input.deviceId !== undefined) {
    const binding = await ctx.repos.bindings.findActive(input.deviceId, host.id)
    if (!binding) {
      throw new DomainError('not_found', 'host not found')
    }
  } else {
    throw new DomainError('forbidden', 'host deletion requires a token or a binding')
  }

  if (ctx.dns) {
    await ctx.dns.deleteAaaa(host.fqdn)
    await ctx.dns.clearTxt(host.fqdn)
  }
  await ctx.repos.acmeChallenges.deleteByHost(host.id)
  await ctx.repos.bindings.revokeByHost(host.id, new Date(ctx.clock.now()))
  await ctx.repos.hosts.softDelete(host.id, new Date(ctx.clock.now()))
  await ctx.repos.audit.write({
    actorKind: input.token !== undefined ? 'host' : 'device',
    actorId: input.token !== undefined ? host.id : (input.deviceId ?? null),
    hostId: host.id,
    action: 'host.delete',
    detail: { hostId: host.id },
    sourceIp: input.sourceIp ?? null,
  })
}
