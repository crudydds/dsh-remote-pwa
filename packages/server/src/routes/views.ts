/**
 * Read models: the wire shapes assembled from repository rows.
 *
 * The domain layer owns every mutation, but it deliberately has no "read a host
 * status" use case (T2 scope). The route layer therefore composes the read
 * models here from repositories — reads only, no business rules.
 */

import { randomUUID } from 'node:crypto'

import {
  ProbeResultSchema,
  type DeviceHostSummary,
  type HostStatus,
  type ProbeResult,
} from '@dsh-link/shared'

import type { DomainContext } from '../domain/index.js'
import { DomainError } from '../domain/index.js'
import type { HostRow } from '../db/repositories/index.js'

/**
 * A host counts as online while its last address report is younger than this.
 *
 * The contract does not define `online`; the plugin reports its address at most
 * once a minute (`addressPollSec=60`), so five minutes tolerates four missed
 * reports while staying meaningful.
 */
export const ONLINE_WINDOW_MS = 5 * 60 * 1000

/** Read a stored `probe_status` jsonb value, or `null` when it is not a probe result. */
export function readProbeResult(value: unknown): ProbeResult | null {
  const parsed = ProbeResultSchema.safeParse(value)
  return parsed.success ? parsed.data : null
}

/**
 * Normalize an `inet` column for the wire.
 *
 * `pg` may append the prefix length (`2a00::1/128`); the wire schema wants a
 * bare address. Anything else is passed through and rejected by the schema.
 */
export function wireIpv6(value: string | null): string | null {
  if (value === null) return null
  const slash = value.indexOf('/')
  return slash === -1 ? value : value.slice(0, slash)
}

/** Build `HostStatus` (docs/CONTRACTS.md §2.3). */
export async function buildHostStatus(ctx: DomainContext, host: HostRow): Promise<HostStatus> {
  const bindings = await ctx.repos.bindings.listByHost(host.id)
  return {
    hostId: host.id,
    subdomain: host.subdomain,
    fqdn: host.fqdn,
    ipv6: wireIpv6(host.ipv6),
    port: host.port,
    lastSeenAt: host.lastSeenAt,
    certNotBefore: host.certNotBefore,
    certNotAfter: host.certNotAfter,
    probe: readProbeResult(host.probeStatus),
    bindings: bindings.length,
  }
}

/** Build one `DeviceHostSummary` (docs/CONTRACTS.md §2.4 + §12.3 `bindingId`). */
export function buildDeviceHostSummary(
  ctx: DomainContext,
  host: HostRow,
  bindingId: string,
): DeviceHostSummary {
  const lastSeenMs = host.lastSeenAt === null ? null : Date.parse(host.lastSeenAt)
  const online =
    lastSeenMs !== null && Number.isFinite(lastSeenMs) && ctx.clock.now() - lastSeenMs <= ONLINE_WINDOW_MS
  return {
    hostId: host.id,
    fqdn: host.fqdn,
    ipv6: wireIpv6(host.ipv6),
    port: host.port,
    hasCa: host.caPem !== null,
    online,
    lastSeenAt: host.lastSeenAt,
    certNotAfter: host.certNotAfter,
    probe: readProbeResult(host.probeStatus),
    bindingId,
  }
}

/**
 * Persist a WebAuthn challenge so the matching verify/register call can consume it.
 *
 * Why the route does this: `buildPasskey{Creation,Request}Options` generate a
 * WebAuthn challenge but never store it, while `registerPasskey` /
 * `verifyPasskeyAssertion` consume a row from `challenges` (single use, 5 min).
 * Without this write every Passkey ceremony would fail with `expired`. The row
 * is created here rather than in the domain because T2 owns `domain/**`.
 */
export async function rememberWebAuthnChallenge(
  ctx: DomainContext,
  input: { deviceId: string; challenge: unknown },
): Promise<void> {
  if (typeof input.challenge !== 'string' || input.challenge.length === 0) {
    throw new DomainError('internal', 'passkey options did not contain a challenge')
  }
  await ctx.repos.challenges.create({
    id: randomUUID(),
    deviceId: input.deviceId,
    challenge: input.challenge,
    expiresAt: new Date(ctx.clock.now() + ctx.challengeTtlMs),
  })
}

/** Read `challenge` from `response.clientDataJSON`, which the ceremony echoes back. */
export function challengeFromWebAuthnPayload(payload: unknown): string | null {
  if (typeof payload !== 'object' || payload === null) return null
  const response = (payload as { response?: unknown }).response
  if (typeof response !== 'object' || response === null) return null
  const clientData = (response as { clientDataJSON?: unknown }).clientDataJSON
  if (typeof clientData !== 'string' || clientData.length === 0) return null
  try {
    const parsed = JSON.parse(Buffer.from(clientData, 'base64url').toString('utf8')) as {
      challenge?: unknown
    }
    return typeof parsed.challenge === 'string' && parsed.challenge.length > 0
      ? parsed.challenge
      : null
  } catch {
    return null
  }
}

/** Load the device row of a session, or fail with `unauthorized` (revoked device). */
export async function loadSessionDevice(ctx: DomainContext, deviceId: string) {
  const device = await ctx.repos.devices.findById(deviceId)
  if (device === null || device.status !== 'active') {
    throw new DomainError('unauthorized', 'device is revoked or unknown')
  }
  return device
}
