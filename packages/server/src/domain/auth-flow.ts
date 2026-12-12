/**
 * Authentication flows that combine several use cases.
 *
 * These are the sequences the route layer calls, so the HTTP layer never has to
 * orchestrate domain steps itself.
 */

import type { DomainContext } from './context.js'
import { DomainError } from './errors.js'
import { consumeChallenge, issueSession, verifyDeviceSignature } from './identity.js'
import { registerPasskey, verifyPasskeyAssertion } from './passkeys.js'

/** `POST /v1/auth/device` — verify the device signature and return Passkey options. */
export async function authenticateDevice(
  ctx: DomainContext,
  input: { deviceId: string; challenge: string; signature: string },
): Promise<{ passkeyRequired: true; passkeyOptions: Record<string, unknown> }> {
  await consumeChallenge(ctx, { deviceId: input.deviceId, challenge: input.challenge })
  await verifyDeviceSignature(ctx, {
    deviceId: input.deviceId,
    challenge: input.challenge,
    signature: input.signature,
  })
  const passkeys = await ctx.repos.passkeys.listByDevice(input.deviceId)
  if (passkeys.length === 0) {
    const { buildPasskeyCreationOptions } = await import('./passkeys.js')
    const creation = await buildPasskeyCreationOptions(ctx, { deviceId: input.deviceId })
    return { passkeyRequired: true, passkeyOptions: creation.options }
  }
  const { buildPasskeyRequestOptions } = await import('./passkeys.js')
  const request = await buildPasskeyRequestOptions(ctx, { deviceId: input.deviceId })
  return { passkeyRequired: true, passkeyOptions: request.options }
}

/**
 * `POST /v1/auth/passkey/verify` — register a first Passkey or verify an
 * assertion; a session is issued on success.
 */
export async function verifyPasskey(
  ctx: DomainContext,
  input: {
    deviceId: string
    challenge: string
    attestation?: Record<string, unknown>
    assertion?: Record<string, unknown>
    sourceIp?: string | null
  },
): Promise<{ sessionId: string; token: string; sessionExpiresAt: string }> {
  if (input.attestation && input.assertion) {
    throw new DomainError('invalid_request', 'provide either attestation or assertion')
  }
  if (input.attestation) {
    await registerPasskey(ctx, {
      deviceId: input.deviceId,
      challenge: input.challenge,
      attestation: input.attestation,
      sourceIp: input.sourceIp ?? null,
    })
  } else if (input.assertion) {
    await verifyPasskeyAssertion(ctx, {
      deviceId: input.deviceId,
      challenge: input.challenge,
      assertion: input.assertion,
      sourceIp: input.sourceIp ?? null,
    })
  } else {
    throw new DomainError('invalid_request', 'attestation or assertion is required')
  }
  const session = await issueSession(ctx, { deviceId: input.deviceId })
  return {
    sessionId: session.sessionId,
    token: session.token,
    sessionExpiresAt: session.expiresAt,
  }
}

/**
 * `POST /v1/auth/passkey/verify` in "step-up" mode: the session already exists
 * and only needs its `stepup_at` refreshed.
 */
export async function stepUpSession(
  ctx: DomainContext,
  input: {
    deviceId: string
    sessionId: string
    challenge: string
    assertion: Record<string, unknown>
    sourceIp?: string | null
  },
): Promise<void> {
  await verifyPasskeyAssertion(ctx, {
    deviceId: input.deviceId,
    challenge: input.challenge,
    assertion: input.assertion,
    sourceIp: input.sourceIp ?? null,
  })
  await ctx.repos.sessions.setStepup(input.sessionId, new Date(ctx.clock.now()))
}
