/**
 * Invite codes — domain rules.
 *
 * Contract §2.1: an invite code is 128 bits of random data, stored as a SHA-256
 * digest, redeemable exactly once, optionally expiring.
 */

import { randomUUID } from 'node:crypto'

import { generateInviteCode, normalizeInviteCode, formatInviteCode } from '@dsh-link/shared'

import { sha256Hex } from './crypto.js'
import { DomainError } from './errors.js'

export interface InviteUseCaseDeps {
  repos: {
    invites: {
      create(input: {
        id: string
        codeHash: string
        label?: string | null
        expiresAt?: Date | null
      }): Promise<{ id: string; codeHash: string; label: string | null; expiresAt: string | null; usedAt: string | null; usedByDevice: string | null; createdAt: string }>
      findByCodeHash(codeHash: string): Promise<{ id: string; codeHash: string; label: string | null; expiresAt: string | null; usedAt: string | null; usedByDevice: string | null; createdAt: string } | null>
      markUsed(id: string, deviceId: string, usedAt: Date): Promise<boolean>
      revoke(id: string, revokedAt: Date): Promise<boolean>
      list(limit?: number): Promise<{ id: string; codeHash: string; label: string | null; expiresAt: string | null; usedAt: string | null; usedByDevice: string | null; createdAt: string }[]>
    }
    devices: {
      create(input: { id: string; publicKeyJwk: unknown; name: string; platform: string }): Promise<{ id: string }>
    }
    audit: {
      write(input: {
        actorKind: 'device' | 'host' | 'admin' | 'system'
        actorId?: string | null
        hostId?: string | null
        action: string
        detail?: unknown
        sourceIp?: string | null
      }): Promise<unknown>
    }
  }
  clock: { now(): number }
  random: (length: number) => Uint8Array
  logger: { debug(m: string, ...a: unknown[]): void; info(m: string, ...a: unknown[]): void; warn(m: string, ...a: unknown[]): void; error(m: string, ...a: unknown[]): void }
}

/** Result of creating an invite (admin flow). */
export interface CreatedInvite {
  inviteId: string
  /** Plaintext code — returned exactly once. */
  inviteCode: string
  /** Display form `XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`. */
  displayCode: string
  expiresAt: string | null
}

/** Result of redeeming an invite. */
export interface RedeemedInvite {
  deviceId: string
}

/**
 * Create an invite code.
 *
 * The plaintext code is returned once; only its SHA-256 digest is stored.
 */
export async function createInvite(
  deps: InviteUseCaseDeps,
  input: { label?: string | null; expiresInHours?: number | null },
): Promise<CreatedInvite> {
  // `generateInviteCode` returns the grouped display form; only the canonical
  // ungrouped form is hashed, matching `redeemInvite`.
  const plain = generateInviteCode(deps.random)
  const canonical = normalizeInviteCode(plain)
  if (canonical === null) {
    throw new DomainError('internal', 'generated invite code is not canonical')
  }
  const codeHash = sha256Hex(canonical)
  const now = deps.clock.now()
  const expiresAt =
    input.expiresInHours && input.expiresInHours > 0
      ? new Date(now + input.expiresInHours * 60 * 60 * 1000)
      : null
  const row = await deps.repos.invites.create({
    id: randomUUID(),
    codeHash,
    label: input.label ?? null,
    expiresAt,
  })
  deps.logger.info('invite created', { inviteId: row.id, label: row.label })
  return {
    inviteId: row.id,
    inviteCode: plain,
    displayCode: formatInviteCode(plain),
    expiresAt: row.expiresAt,
  }
}

/** Revoke an unused invite. */
export async function revokeInvite(
  deps: InviteUseCaseDeps,
  input: { inviteId: string },
): Promise<void> {
  const revoked = await deps.repos.invites.revoke(input.inviteId, new Date(deps.clock.now()))
  if (!revoked) {
    throw new DomainError('conflict', 'invite is already used or does not exist')
  }
}

/**
 * Redeem an invite code.
 *
 * Order of operations (all inside one transaction at the caller level):
 * validate -> consume once -> create the device -> audit.
 *
 * An unknown, expired or already-used code always fails with `invalid_invite`;
 * the caller cannot distinguish the three cases.
 */
export async function redeemInvite(
  deps: InviteUseCaseDeps,
  input: {
    inviteCode: string
    deviceName: string
    publicKeyJwk: unknown
    platform: string
    sourceIp?: string | null
  },
): Promise<RedeemedInvite> {
  const canonical = normalizeInviteCode(input.inviteCode)
  if (canonical === null) {
    throw new DomainError('invalid_invite', 'invite code is not valid')
  }
  const codeHash = sha256Hex(canonical)
  const invite = await deps.repos.invites.findByCodeHash(codeHash)
  if (!invite) {
    throw new DomainError('invalid_invite', 'invite code is not valid')
  }
  const now = new Date(deps.clock.now())
  if (invite.usedAt !== null) {
    throw new DomainError('invalid_invite', 'invite code is not valid')
  }
  if (invite.expiresAt !== null && new Date(invite.expiresAt).getTime() <= now.getTime()) {
    throw new DomainError('invalid_invite', 'invite code is not valid')
  }

  const deviceId = randomUUID()
  const consumed = await deps.repos.invites.markUsed(invite.id, deviceId, now)
  if (!consumed) {
    // Another request consumed it in the meantime.
    throw new DomainError('invalid_invite', 'invite code is not valid')
  }

  await deps.repos.devices.create({
    id: deviceId,
    publicKeyJwk: input.publicKeyJwk,
    name: input.deviceName,
    platform: input.platform,
  })

  await deps.repos.audit.write({
    actorKind: 'device',
    actorId: deviceId,
    action: 'invite.redeem',
    detail: { inviteId: invite.id, deviceName: input.deviceName, platform: input.platform },
    sourceIp: input.sourceIp ?? null,
  })

  deps.logger.info('invite redeemed', { inviteId: invite.id, deviceId })
  return { deviceId }
}
