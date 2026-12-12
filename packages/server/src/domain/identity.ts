/**
 * Challenges, device signatures, Passkeys, sessions, recovery codes.
 *
 * Contract §2.1. Everything here is pure domain logic: the repositories, the
 * `Clock`, the random source and the logger are injected.
 */

import { createPublicKey, randomUUID, verify as cryptoVerify } from 'node:crypto'

import {
  base64UrlEncode,
  base64UrlDecode,
  generateSecret,
  sha256Hex,
} from './crypto.js'
import { DomainError } from './errors.js'
import type { DomainContext } from './context.js'

/** Random source used by this module. */
export type RandomSource = (length: number) => Uint8Array

/* ------------------------------------------------------------------ */
/* Challenges                                                          */
/* ------------------------------------------------------------------ */

export interface ChallengeResult {
  challenge: string
  expiresAt: string
}

/**
 * Issue a challenge for a device.
 *
 * 256 bits of randomness, base64url encoded, valid for five minutes, bound to
 * the device.
 */
export async function issueChallenge(
  ctx: DomainContext,
  input: { deviceId: string },
): Promise<ChallengeResult> {
  const device = await ctx.repos.devices.findById(input.deviceId)
  if (!device || device.status !== 'active') {
    throw new DomainError('not_found', 'device not found')
  }
  const challenge = base64UrlEncode(ctx.random(32))
  const expiresAt = new Date(ctx.clock.now() + ctx.challengeTtlMs)
  await ctx.repos.challenges.create({
    id: randomUUID(),
    deviceId: input.deviceId,
    challenge,
    expiresAt,
  })
  return { challenge, expiresAt: expiresAt.toISOString() }
}

/**
 * Consume a challenge exactly once.
 *
 * The repository performs the compare-and-set, so a second consumption of the
 * same challenge fails. The challenge must also belong to `deviceId` and must
 * not be expired.
 */
export async function consumeChallenge(
  ctx: DomainContext,
  input: { deviceId: string; challenge: string },
): Promise<void> {
  const row = await ctx.repos.challenges.consume(input.challenge, new Date(ctx.clock.now()))
  if (!row || row.deviceId !== input.deviceId) {
    throw new DomainError('expired', 'challenge is invalid, expired or already used')
  }
}

/* ------------------------------------------------------------------ */
/* Device signature                                                    */
/* ------------------------------------------------------------------ */

/** A device public key in JWK form. */
export interface DevicePublicKeyJwk {
  kty: string
  crv: string
  x: string
  y: string
  alg?: string
}

/**
 * Verify an ECDSA P-256 (ES256) signature over the UTF-8 bytes of a challenge.
 *
 * The public key is imported from the device's stored JWK; a malformed JWK or a
 * bad signature both fail with `invalid_signature`.
 */
export async function verifyDeviceSignature(
  ctx: DomainContext,
  input: { deviceId: string; challenge: string; signature: string },
): Promise<void> {
  const device = await ctx.repos.devices.findById(input.deviceId)
  if (!device || device.status !== 'active') {
    throw new DomainError('not_found', 'device not found')
  }
  const jwk = device.publicKeyJwk as DevicePublicKeyJwk | null
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new DomainError('invalid_signature', 'device public key is not a P-256 key')
  }
  const signature = base64UrlDecode(input.signature)
  if (!signature || signature.length === 0) {
    throw new DomainError('invalid_signature', 'signature is not valid base64url')
  }
  let key: ReturnType<typeof createPublicKey>
  try {
    key = createPublicKey({ key: { ...jwk, alg: 'ES256' } as never, format: 'jwk' })
  } catch {
    throw new DomainError('invalid_signature', 'device public key could not be imported')
  }
  /**
   * Both ECDSA signature encodings are accepted.
   *
   * `WebCrypto` — the only signer the phone UI has (docs/TASKS.md T5,
   * `packages/web/src/device-key.ts`) — returns the raw 64-byte `r || s` form,
   * while Node's `verify` defaults to ASN.1 DER. Verifying only DER made every
   * real phone signature fail with `invalid_signature` even though the T2 tests
   * (which signed with Node's DER default) passed; the T8 e2e caught it.
   * Raw is only tried for the exact 64-byte length of a P-256 signature.
   */
  const signatureBytes = Buffer.from(signature)
  /**
   * `dsaEncoding` is only honoured by the one-shot `crypto.verify()`. The third
   * argument of `verifier.verify()` is a *text* encoding, so passing
   * `'ieee-p1363'` there silently falls back to DER and every raw signature
   * verifies as `false` — the exact shape this e2e caught.
   */
  const verifyWith = (encoding: 'der' | 'ieee-p1363'): boolean =>
    cryptoVerify(
      'SHA256',
      Buffer.from(input.challenge, 'utf8'),
      { key, dsaEncoding: encoding },
      signatureBytes,
    )
  const ok = verifyWith('der') || (signatureBytes.length === 64 && verifyWith('ieee-p1363'))
  if (!ok) {
    throw new DomainError('invalid_signature', 'signature does not match the challenge')
  }
}

/* ------------------------------------------------------------------ */
/* Sessions                                                            */
/* ------------------------------------------------------------------ */

export interface SessionIssueResult {
  sessionId: string
  /** Plaintext session token — returned once, stored hashed. */
  token: string
  expiresAt: string
}

/** Issue a session for a device. Only the SHA-256 digest is stored. */
export async function issueSession(
  ctx: DomainContext,
  input: { deviceId: string },
): Promise<SessionIssueResult> {
  const token = generateSecret(ctx.random)
  const tokenHash = sha256Hex(token)
  const expiresAt = new Date(ctx.clock.now() + ctx.sessionTtlMs)
  const row = await ctx.repos.sessions.create({
    id: randomUUID(),
    tokenHash,
    deviceId: input.deviceId,
    expiresAt,
  })
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    action: 'session.create',
    detail: { sessionId: row.id },
  })
  return { sessionId: row.id, token, expiresAt: row.expiresAt }
}

/** A session resolved from a bearer token. */
export interface ResolvedSession {
  sessionId: string
  deviceId: string
  expiresAt: string
  stepUpAt: string | null
}

/**
 * Resolve a session from its plaintext token.
 *
 * Expired sessions resolve to `null` (the route layer answers `unauthorized`).
 */
export async function resolveSession(
  ctx: DomainContext,
  input: { token: string },
): Promise<ResolvedSession | null> {
  const tokenHash = sha256Hex(input.token)
  const row = await ctx.repos.sessions.findByTokenHash(tokenHash)
  if (!row) return null
  if (new Date(row.expiresAt).getTime() <= ctx.clock.now()) return null
  return {
    sessionId: row.id,
    deviceId: row.deviceId,
    expiresAt: row.expiresAt,
    stepUpAt: row.stepupAt,
  }
}

/** True when the session completed a Passkey assertion within the step-up window. */
export async function isStepUp(
  ctx: DomainContext,
  input: { sessionId: string },
): Promise<boolean> {
  const session = await ctx.repos.sessions.findById(input.sessionId)
  if (!session) return false
  if (!session.stepupAt) return false
  const stepUpTime = new Date(session.stepupAt).getTime()
  const now = ctx.clock.now()
  return stepUpTime <= now && now - stepUpTime < ctx.stepUpTtlMs
}

/** Record a step-up (a recent Passkey assertion) on a session. */
export async function markStepUp(
  ctx: DomainContext,
  input: { sessionId: string },
): Promise<void> {
  await ctx.repos.sessions.setStepup(input.sessionId, new Date(ctx.clock.now()))
}

/** Revoke one session. */
export async function revokeSession(
  ctx: DomainContext,
  input: { sessionId: string },
): Promise<boolean> {
  return ctx.repos.sessions.delete(input.sessionId)
}

/* ------------------------------------------------------------------ */
/* Recovery codes                                                      */
/* ------------------------------------------------------------------ */

/** Plaintext recovery codes are only returned once, at creation time. */
export interface RecoveryCodesIssued {
  codes: string[]
}

/** Number of recovery codes generated per request (contract: 10). */
export const RECOVERY_CODE_COUNT = 10

/**
 * Generate ten recovery codes for a device.
 *
 * Only the SHA-256 digests are stored; the plaintext is returned once.
 */
export async function generateRecoveryCodes(
  ctx: DomainContext,
  input: { deviceId: string },
): Promise<RecoveryCodesIssued> {
  const codes: string[] = []
  const rows: { id: string; deviceId: string; codeHash: string }[] = []
  for (let index = 0; index < RECOVERY_CODE_COUNT; index += 1) {
    const plain = generateSecret(ctx.random)
    codes.push(plain)
    rows.push({ id: randomUUID(), deviceId: input.deviceId, codeHash: sha256Hex(plain) })
  }
  await ctx.repos.recoveryCodes.createMany(rows)
  return { codes }
}

/** True when the device still has unused recovery codes. */
export async function hasRecoveryCodes(
  ctx: DomainContext,
  input: { deviceId: string },
): Promise<boolean> {
  return (await ctx.repos.recoveryCodes.countUnusedByDevice(input.deviceId)) > 0
}

/**
 * Recover a device with a recovery code.
 *
 * The code is consumed once; the device public key is rotated in place (same
 * `deviceId`); every session and every Passkey of the device is revoked; the
 * bindings are kept.
 */
export async function recoverDevice(
  ctx: DomainContext,
  input: {
    recoveryCode: string
    deviceName: string
    publicKeyJwk: unknown
    platform: string
    sourceIp?: string | null
  },
): Promise<{ deviceId: string }> {
  const codeHash = sha256Hex(input.recoveryCode)
  const code = await ctx.repos.recoveryCodes.findUnusedByHash(codeHash)
  if (!code) {
    throw new DomainError('unauthorized', 'recovery code is not valid')
  }
  const consumed = await ctx.repos.recoveryCodes.markUsed(code.id, new Date(ctx.clock.now()))
  if (!consumed) {
    throw new DomainError('unauthorized', 'recovery code is not valid')
  }
  await ctx.repos.devices.rotatePublicKey(
    code.deviceId,
    input.publicKeyJwk,
    input.deviceName,
    input.platform,
  )
  const revokedSessions = await ctx.repos.sessions.deleteByDevice(code.deviceId)
  const revokedPasskeys = await ctx.repos.passkeys.deleteByDevice(code.deviceId)
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: code.deviceId,
    action: 'device.recover',
    detail: {
      revokedSessions,
      revokedPasskeys,
      deviceName: input.deviceName,
      platform: input.platform,
    },
    sourceIp: input.sourceIp ?? null,
  })
  ctx.logger.info('device recovered', { deviceId: code.deviceId, revokedSessions, revokedPasskeys })
  return { deviceId: code.deviceId }
}

/** Revoke a device: status `revoked`, all sessions and bindings dropped. */
export async function revokeDevice(
  ctx: DomainContext,
  input: { deviceId: string; sourceIp?: string | null },
): Promise<void> {
  const revoked = await ctx.repos.devices.revoke(input.deviceId)
  if (!revoked) {
    throw new DomainError('not_found', 'device not found')
  }
  const revokedSessions = await ctx.repos.sessions.deleteByDevice(input.deviceId)
  const revokedBindings = await ctx.repos.bindings.revokeByDevice(
    input.deviceId,
    new Date(ctx.clock.now()),
  )
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    action: 'device.revoke',
    detail: { revokedSessions, revokedBindings },
    sourceIp: input.sourceIp ?? null,
  })
}
