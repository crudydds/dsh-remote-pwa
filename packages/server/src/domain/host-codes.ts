/**
 * Host codes — domain rules.
 *
 * Contract §2.2. Flow:
 *
 * 1. The plugin asks for a host code (`POST /v1/host-codes`) and receives a
 *    `hostCode` (8 symbols, shown to the user) and a `hostSecret` (256 bits,
 *    proves possession to the polling client). Only digests are stored.
 * 2. The phone looks the code up, approves or denies it.
 * 3. The plugin polls for the token; the first successful poll after approval
 *    returns the device token exactly once.
 */

import { randomUUID } from 'node:crypto'

import { generateHostCode, generateSubdomain, normalizeHostCode } from '@dsh-link/shared'

import { generateSecret, sha256Hex } from './crypto.js'
import type { DomainContext } from './context.js'
import { DomainError } from './errors.js'

/** Maximum number of subdomain-label collisions tolerated before giving up. */
export const SUBDOMAIN_MAX_ATTEMPTS = 5

/** Result of creating a host code. */
export interface HostCodeCreated {
  codeId: string
  /** Plaintext 256-bit secret — returned once. */
  hostSecret: string
  /** Plaintext 8-symbol code — returned once. */
  hostCode: string
  verificationUri: string
  expiresAt: string
  pollIntervalMs: number
}

/** Result of looking a host code up. */
export interface HostCodeLookup {
  codeId: string
  hostName: string | null
  expiresAt: string
  status: 'pending' | 'approved' | 'denied' | 'expired' | 'claimed'
}

/** Result of approving a host code. */
export interface HostCodeApproved {
  hostId: string
  subdomain: string
  fqdn: string
}

/** Result of polling for the device token. */
export type HostCodeTokenResult =
  | { status: 'pending' }
  | { status: 'claimed'; hostId: string; subdomain: string; fqdn: string; deviceToken: string }
  | { status: 'denied' }
  | { status: 'expired' }

/**
 * Request a host code.
 *
 * The visible code and the secret are both stored as SHA-256 digests.
 */
export async function createHostCode(
  ctx: DomainContext,
  input: { hostName?: string | null; clientVersion?: string | null; sourceIp?: string | null },
): Promise<HostCodeCreated> {
  const hostCode = generateHostCode(ctx.random)
  const hostSecret = generateSecret(ctx.random)
  const codeId = randomUUID()
  const expiresAt = new Date(ctx.clock.now() + ctx.hostCodeTtlMs)
  await ctx.repos.hostCodes.create({
    id: codeId,
    codeHash: sha256Hex(hostCode),
    hostSecretHash: sha256Hex(hostSecret),
    hostName: input.hostName ?? null,
    expiresAt,
    sourceIp: input.sourceIp ?? null,
  })
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: null,
    action: 'host_code.create',
    detail: { codeId, hostName: input.hostName ?? null, clientVersion: input.clientVersion ?? null },
    sourceIp: input.sourceIp ?? null,
  })
  return {
    codeId,
    hostSecret,
    hostCode,
    verificationUri: `${ctx.publicUrl.replace(/\/$/, '')}/bind?code=${hostCode}`,
    expiresAt: expiresAt.toISOString(),
    pollIntervalMs: 2000,
  }
}

/**
 * Look a host code up by its visible code.
 *
 * The code is normalized (case, separators, confusables) before hashing.
 */
export async function lookupHostCode(
  ctx: DomainContext,
  input: { hostCode: string },
): Promise<HostCodeLookup> {
  const canonical = normalizeHostCode(input.hostCode)
  if (canonical === null) {
    throw new DomainError('not_found', 'host code not found')
  }
  const row = await ctx.repos.hostCodes.findByCodeHash(sha256Hex(canonical))
  if (!row) {
    throw new DomainError('not_found', 'host code not found')
  }
  const status = effectiveStatus(ctx, row.status, row.expiresAt)
  return {
    codeId: row.id,
    hostName: row.hostName,
    expiresAt: row.expiresAt,
    status,
  }
}

/** The status of a host code, with lazy expiry applied. */
function effectiveStatus(
  ctx: DomainContext,
  status: string,
  expiresAt: string,
): 'pending' | 'approved' | 'denied' | 'expired' | 'claimed' {
  if (status === 'pending' && new Date(expiresAt).getTime() <= ctx.clock.now()) {
    return 'expired'
  }
  return status as 'pending' | 'approved' | 'denied' | 'expired' | 'claimed'
}

/**
 * Allocate a unique subdomain label.
 *
 * Up to five random attempts; a collision beyond that is a server error.
 */
export async function allocateSubdomain(ctx: DomainContext): Promise<string> {
  for (let attempt = 0; attempt < SUBDOMAIN_MAX_ATTEMPTS; attempt += 1) {
    const subdomain = generateSubdomain(ctx.random)
    const taken = await ctx.repos.hosts.subdomainExists(subdomain)
    if (!taken) return subdomain
  }
  throw new DomainError('internal', 'could not allocate a unique subdomain')
}

/**
 * Approve a host code.
 *
 * A code can only be approved once: the repository performs the
 * compare-and-set on `status = 'pending'`.
 */
export async function approveHostCode(
  ctx: DomainContext,
  input: { codeId: string; deviceId: string; sourceIp?: string | null },
): Promise<HostCodeApproved> {
  const row = await ctx.repos.hostCodes.findById(input.codeId)
  if (!row) {
    throw new DomainError('not_found', 'host code not found')
  }
  const status = effectiveStatus(ctx, row.status, row.expiresAt)
  if (status !== 'pending') {
    throw new DomainError('conflict', 'host code is not pending')
  }

  const hostId = randomUUID()
  const subdomain = await allocateSubdomain(ctx)
  const fqdn = `${subdomain}.${ctx.baseDomain}`

  const deviceToken = generateSecret(ctx.random)
  await ctx.repos.hosts.create({
    id: hostId,
    subdomain,
    fqdn,
    tokenHash: sha256Hex(deviceToken),
  })

  const approved = await ctx.repos.hostCodes.approve(row.id, input.deviceId, hostId)
  if (!approved) {
    throw new DomainError('conflict', 'host code is not pending')
  }

  await createBinding(ctx, { deviceId: input.deviceId, hostId })

  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    hostId,
    action: 'host_code.approve',
    detail: { codeId: row.id, hostId, subdomain },
    sourceIp: input.sourceIp ?? null,
  })
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: hostId,
    hostId,
    action: 'host.token_issue',
    detail: { hostId, subdomain, codeId: row.id },
    sourceIp: input.sourceIp ?? null,
  })

  return { hostId, subdomain, fqdn }
}

/**
 * Deny a host code.
 *
 * Only a pending code can be denied, and only once.
 */
export async function denyHostCode(
  ctx: DomainContext,
  input: { codeId: string; deviceId: string; sourceIp?: string | null },
): Promise<void> {
  const row = await ctx.repos.hostCodes.findById(input.codeId)
  if (!row) {
    throw new DomainError('not_found', 'host code not found')
  }
  const status = effectiveStatus(ctx, row.status, row.expiresAt)
  if (status !== 'pending') {
    throw new DomainError('conflict', 'host code is not pending')
  }
  const denied = await ctx.repos.hostCodes.deny(row.id, input.deviceId)
  if (!denied) {
    throw new DomainError('conflict', 'host code is not pending')
  }
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    action: 'host_code.deny',
    detail: { codeId: row.id },
    sourceIp: input.sourceIp ?? null,
  })
}

/**
 * Poll for the device token.
 *
 * The caller proves possession of the request with the `hostSecret`; the
 * server compares its digest. The device token is handed out exactly once, on
 * the first successful poll after approval.
 */
export async function claimHostCodeToken(
  ctx: DomainContext,
  input: { codeId: string; hostSecret: string },
): Promise<HostCodeTokenResult> {
  const row = await ctx.repos.hostCodes.findById(input.codeId)
  if (!row) {
    throw new DomainError('not_found', 'host code not found')
  }
  if (sha256Hex(input.hostSecret) !== row.hostSecretHash) {
    throw new DomainError('forbidden', 'host secret does not match')
  }
  const status = effectiveStatus(ctx, row.status, row.expiresAt)
  if (status === 'denied') {
    throw new DomainError('forbidden', 'host code was denied')
  }
  if (status === 'expired') {
    throw new DomainError('expired', 'host code expired')
  }
  if (status === 'pending') {
    return { status: 'pending' }
  }
  if (status === 'claimed') {
    throw new DomainError('forbidden', 'host code was already claimed')
  }
  // status === 'approved': hand out the token exactly once.
  const host = row.hostId ? await ctx.repos.hosts.findById(row.hostId) : null
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  const claimed = await ctx.repos.hostCodes.markClaimed(row.id)
  if (!claimed) {
    throw new DomainError('forbidden', 'host code was already claimed')
  }
  // The device token is not recoverable from the hash: the host row already
  // holds it, so the token is regenerated and the hash replaced. The previous
  // token is invalidated by this rotation.
  const deviceToken = generateSecret(ctx.random)
  await ctx.repos.hosts.rotateToken(host.id, sha256Hex(deviceToken))
  return {
    status: 'claimed',
    hostId: host.id,
    subdomain: host.subdomain,
    fqdn: host.fqdn,
    deviceToken,
  }
}

/**
 * Create a host code for an already registered host (add another phone).
 *
 * The response carries no `hostSecret`: the caller is the host itself, and
 * approving the code only adds a binding — no new device token is issued.
 */
export async function createHostCodeForHost(
  ctx: DomainContext,
  input: { hostId: string; sourceIp?: string | null },
): Promise<{ codeId: string; hostCode: string; verificationUri: string; expiresAt: string }> {
  const host = await ctx.repos.hosts.findLiveById(input.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  const hostCode = generateHostCode(ctx.random)
  const hostSecret = generateSecret(ctx.random)
  const codeId = randomUUID()
  const expiresAt = new Date(ctx.clock.now() + ctx.hostCodeTtlMs)
  await ctx.repos.hostCodes.create({
    id: codeId,
    codeHash: sha256Hex(hostCode),
    hostSecretHash: sha256Hex(hostSecret),
    hostName: host.fqdn,
    expiresAt,
    sourceIp: input.sourceIp ?? null,
  })
  await ctx.repos.audit.write({
    actorKind: 'host',
    actorId: host.id,
    hostId: host.id,
    action: 'host_code.create',
    detail: { codeId, hostId: host.id, kind: 'host_add_device' },
    sourceIp: input.sourceIp ?? null,
  })
  return {
    codeId,
    hostCode,
    verificationUri: `${ctx.publicUrl.replace(/\/$/, '')}/bind?code=${hostCode}`,
    expiresAt: expiresAt.toISOString(),
  }
}

/**
 * Approve a host code created for an existing host.
 *
 * Only a binding is added; the host keeps its current device token.
 */
export async function approveHostCodeForHost(
  ctx: DomainContext,
  input: { codeId: string; deviceId: string; sourceIp?: string | null },
): Promise<{ hostId: string }> {
  const row = await ctx.repos.hostCodes.findById(input.codeId)
  if (!row) {
    throw new DomainError('not_found', 'host code not found')
  }
  const status = effectiveStatus(ctx, row.status, row.expiresAt)
  if (status !== 'pending') {
    throw new DomainError('conflict', 'host code is not pending')
  }
  if (!row.hostId) {
    throw new DomainError('conflict', 'host code is not a host-add-device code')
  }
  const host = await ctx.repos.hosts.findLiveById(row.hostId)
  if (!host) {
    throw new DomainError('not_found', 'host not found')
  }
  const approved = await ctx.repos.hostCodes.approve(row.id, input.deviceId, host.id)
  if (!approved) {
    throw new DomainError('conflict', 'host code is not pending')
  }
  await createBinding(ctx, { deviceId: input.deviceId, hostId: host.id })
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    hostId: host.id,
    action: 'host_code.approve',
    detail: { codeId: row.id, hostId: host.id, kind: 'host_add_device' },
    sourceIp: input.sourceIp ?? null,
  })
  return { hostId: host.id }
}

/* ------------------------------------------------------------------ */
/* Bindings (shared by the host-code flow and the binding endpoints)   */
/* ------------------------------------------------------------------ */

/** Create a binding between a device and a host (idempotent). */
export async function createBinding(
  ctx: DomainContext,
  input: { deviceId: string; hostId: string; sourceIp?: string | null },
): Promise<{ bindingId: string; created: boolean }> {
  const existing = await ctx.repos.bindings.findActive(input.deviceId, input.hostId)
  if (existing) {
    return { bindingId: existing.id, created: false }
  }
  const bindingId = randomUUID()
  try {
    await ctx.repos.bindings.create({
      id: bindingId,
      deviceId: input.deviceId,
      hostId: input.hostId,
    })
  } catch (error) {
    // The partial unique index rejected a concurrent insert: read it back.
    const raced = await ctx.repos.bindings.findActive(input.deviceId, input.hostId)
    if (raced) return { bindingId: raced.id, created: false }
    throw error
  }
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    hostId: input.hostId,
    action: 'binding.create',
    detail: { bindingId, hostId: input.hostId },
    sourceIp: input.sourceIp ?? null,
  })
  return { bindingId, created: true }
}

/** Revoke a binding (device side or host side). */
export async function revokeBinding(
  ctx: DomainContext,
  input: { bindingId: string; actorKind?: 'device' | 'host'; sourceIp?: string | null },
): Promise<void> {
  const binding = await ctx.repos.bindings.findById(input.bindingId)
  if (!binding) {
    throw new DomainError('not_found', 'binding not found')
  }
  const revoked = await ctx.repos.bindings.revoke(binding.id, new Date(ctx.clock.now()))
  if (!revoked) {
    throw new DomainError('not_found', 'binding not found')
  }
  await ctx.repos.audit.write({
    actorKind: input.actorKind ?? 'device',
    actorId: input.actorKind === 'host' ? binding.hostId : binding.deviceId,
    hostId: binding.hostId,
    action: 'binding.revoke',
    detail: { bindingId: binding.id, deviceId: binding.deviceId, hostId: binding.hostId },
    sourceIp: input.sourceIp ?? null,
  })
}
