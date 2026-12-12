/**
 * Identity routes — docs/CONTRACTS.md §2.1.
 *
 * | endpoint | auth | notes |
 * |---|---|---|
 * | `POST /v1/invites/redeem`        | none    | 10/h/IP, then a device challenge is issued |
 * | `POST /v1/auth/challenge`        | none    | 60/h/IP |
 * | `POST /v1/auth/device`           | none    | 60/h/IP, signature + WebAuthn options, no session |
 * | `POST /v1/auth/passkey/options`  | none    | 60/h/IP, request options (§12.1) |
 * | `POST /v1/auth/passkey/verify`   | none    | 60/h/IP, 200 + `Set-Cookie` |
 * | `POST /v1/auth/recover`          | none    | rotate key, revoke sessions/passkeys |
 * | `GET  /v1/devices/me`            | session | |
 * | `POST /v1/devices/me/passkeys/options` | session | creation options |
 * | `POST /v1/devices/me/passkeys`   | session | register a Passkey |
 * | `POST /v1/devices/me/recovery-codes` | stepup | 10 one-time codes |
 * | `DELETE /v1/devices/me`          | stepup | revoke device + sessions |
 */

import type { FastifyInstance, FastifyRequest } from 'fastify'
import { z } from 'zod'

import {
  AuthChallengeRequestSchema,
  AuthChallengeResponseSchema,
  AuthDeviceRequestSchema,
  AuthDeviceResponseSchema,
  AuthRecoverRequestSchema,
  AuthRecoverResponseSchema,
  DeviceDeleteRequestSchema,
  DeviceIdSchema,
  DeviceMeResponseSchema,
  InviteRedeemRequestSchema,
  InviteRedeemResponseSchema,
  PasskeyOptionsSchema,
  PasskeyOptionsResponseSchema,
  PasskeyRegisterRequestSchema,
  PasskeyRegisterResponseSchema,
  PasskeyVerifyRequestSchema,
  PasskeyVerifyResponseSchema,
  RecoveryCodesRequestSchema,
  RecoveryCodesResponseSchema,
} from '@dsh-link/shared'

import {
  RATE_LIMIT_BUCKETS,
  RATE_LIMITS,
  authenticateDevice,
  buildPasskeyCreationOptions,
  buildPasskeyRequestOptions,
  generateRecoveryCodes,
  hasRecoveryCodes,
  issueChallenge,
  markStepUp,
  recoverDevice,
  redeemInvite,
  registerPasskey,
  revokeDevice,
  verifyPasskey,
} from '../domain/index.js'
import { DomainError } from '../domain/index.js'
import type { RouteDeps } from './deps.js'
import { clientIpOf, parseBody, sendParsed } from './errors.js'
import {
  clearSessionCookie,
  enforceRateLimit,
  requireSession,
  requireSessionWrite,
  requireStepUp,
  setSessionCookie,
} from './auth.js'
import {
  challengeFromWebAuthnPayload,
  loadSessionDevice,
  rememberWebAuthnChallenge,
} from './views.js'

/** `POST /v1/auth/passkey/options` request: `{ deviceId }` (§2.1, §12.1). */
const PasskeyLoginOptionsRequestSchema = z.object({ deviceId: DeviceIdSchema })

/**
 * `POST /v1/auth/passkey/options` response: `{ passkeyOptions }` request options.
 *
 * Kept local because the shared registry entry uses an inline copy and the
 * package root does not export a new symbol (T4 may only patch `api/**`).
 */
const PasskeyLoginOptionsResponseSchema = z.object({ passkeyOptions: PasskeyOptionsSchema })

export function registerIdentityRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const { ctx, config } = deps

  /**
   * The shared challenge-ceremony budget (docs/CONTRACTS.md §1, §14.6).
   *
   * `POST /v1/auth/device`, `POST /v1/auth/passkey/options` and
   * `POST /v1/auth/passkey/verify` are all `none` endpoints that do expensive
   * per-request work (ECDSA verification, WebAuthn option building, challenge
   * rows). They share one 60/h/IP bucket so an unauthenticated flooder cannot
   * mint challenges or burn CPU for free. The limit runs after body validation
   * but before any credential or crypto work, matching the invite/host-code
   * routes.
   */
  const consumeChallengeBudget = async (request: FastifyRequest): Promise<void> => {
    await enforceRateLimit(ctx, ctx.clock, {
      bucket: RATE_LIMIT_BUCKETS.challenges,
      key: clientIpOf(request),
      ...RATE_LIMITS.challenges,
      message: 'too many challenge requests from this address',
    })
  }

  /* ---------------------------------------------------------------- */
  /* Invite redemption                                                 */
  /* ---------------------------------------------------------------- */

  app.post('/v1/invites/redeem', async (request, reply) => {
    const body = parseBody(InviteRedeemRequestSchema, request.body)
    await enforceRateLimit(ctx, ctx.clock, {
      bucket: RATE_LIMIT_BUCKETS.inviteRedeem,
      key: clientIpOf(request),
      ...RATE_LIMITS.inviteRedeem,
      message: 'too many invite redemptions from this address',
    })
    const redeemed = await redeemInvite(ctx, {
      inviteCode: body.inviteCode,
      deviceName: body.deviceName,
      publicKeyJwk: body.publicKeyJwk,
      platform: body.platform,
      sourceIp: clientIpOf(request),
    })
    // The response carries the device-signature challenge for the next step.
    const challenge = await issueChallenge(ctx, { deviceId: redeemed.deviceId })
    sendParsed(reply, InviteRedeemResponseSchema, {
      deviceId: redeemed.deviceId,
      challenge: challenge.challenge,
      expiresAt: challenge.expiresAt,
    })
  })

  /* ---------------------------------------------------------------- */
  /* Device challenge + signature                                      */
  /* ---------------------------------------------------------------- */

  app.post('/v1/auth/challenge', async (request, reply) => {
    const body = parseBody(AuthChallengeRequestSchema, request.body)
    await enforceRateLimit(ctx, ctx.clock, {
      bucket: RATE_LIMIT_BUCKETS.challenge,
      key: clientIpOf(request),
      ...RATE_LIMITS.challenge,
      message: 'too many challenge requests from this address',
    })
    const challenge = await issueChallenge(ctx, { deviceId: body.deviceId })
    sendParsed(reply, AuthChallengeResponseSchema, challenge)
  })

  app.post('/v1/auth/device', async (request, reply) => {
    const body = parseBody(AuthDeviceRequestSchema, request.body)
    await consumeChallengeBudget(request)
    const result = await authenticateDevice(ctx, {
      deviceId: body.deviceId,
      challenge: body.challenge,
      signature: body.signature,
    })
    // The WebAuthn challenge inside the returned options must be consumable by
    // `POST /v1/auth/passkey/verify` (§12.2). The domain builder does not store
    // it, so the route persists it here (see `rememberWebAuthnChallenge`).
    await rememberWebAuthnChallenge(ctx, {
      deviceId: body.deviceId,
      challenge: result.passkeyOptions['challenge'],
    })
    sendParsed(reply, AuthDeviceResponseSchema, result)
  })

  // §12.7: the dedicated endpoint for login *request* options.
  app.post('/v1/auth/passkey/options', async (request, reply) => {
    const body = parseBody(PasskeyLoginOptionsRequestSchema, request.body)
    await consumeChallengeBudget(request)
    const options = await buildPasskeyRequestOptions(ctx, { deviceId: body.deviceId })
    await rememberWebAuthnChallenge(ctx, {
      deviceId: body.deviceId,
      challenge: options.options['challenge'],
    })
    sendParsed(reply, PasskeyLoginOptionsResponseSchema, { passkeyOptions: options.options })
  })

  app.post('/v1/auth/passkey/verify', async (request, reply) => {
    const body = parseBody(PasskeyVerifyRequestSchema, request.body)
    await consumeChallengeBudget(request)
    const result = await verifyPasskey(ctx, {
      deviceId: body.deviceId,
      challenge: body.challenge,
      ...('attestation' in body
        ? { attestation: body.attestation as unknown as Record<string, unknown> }
        : { assertion: body.assertion as unknown as Record<string, unknown> }),
      sourceIp: clientIpOf(request),
    })
    // §12.6: registering the first Passkey counts as a step-up, so recovery
    // codes are available immediately after onboarding.
    if ('attestation' in body) {
      await markStepUp(ctx, { sessionId: result.sessionId })
    }
    setSessionCookie(reply, result.token, config.sessionSecret, result.sessionExpiresAt)
    sendParsed(reply, PasskeyVerifyResponseSchema, { sessionExpiresAt: result.sessionExpiresAt })
  })

  app.post('/v1/auth/recover', async (request, reply) => {
    const body = parseBody(AuthRecoverRequestSchema, request.body)
    const recovered = await recoverDevice(ctx, {
      recoveryCode: body.recoveryCode,
      deviceName: body.deviceName,
      publicKeyJwk: body.publicKeyJwk,
      platform: body.platform,
      sourceIp: clientIpOf(request),
    })
    const challenge = await issueChallenge(ctx, { deviceId: recovered.deviceId })
    sendParsed(reply, AuthRecoverResponseSchema, {
      deviceId: recovered.deviceId,
      challenge: challenge.challenge,
      expiresAt: challenge.expiresAt,
    })
  })

  /* ---------------------------------------------------------------- */
  /* Device self-service                                               */
  /* ---------------------------------------------------------------- */

  app.get('/v1/devices/me', async (request, reply) => {
    const session = await requireSession(ctx, config, request)
    const device = await loadSessionDevice(ctx, session.deviceId)
    const [passkeys, recoveryCodes] = await Promise.all([
      ctx.repos.passkeys.countByDevice(device.id),
      hasRecoveryCodes(ctx, { deviceId: device.id }),
    ])
    sendParsed(reply, DeviceMeResponseSchema, {
      deviceId: device.id,
      name: device.name,
      platform: device.platform,
      passkeys,
      hasRecoveryCodes: recoveryCodes,
    })
  })

  app.post('/v1/devices/me/passkeys/options', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    const creation = await buildPasskeyCreationOptions(ctx, { deviceId: session.deviceId })
    await rememberWebAuthnChallenge(ctx, {
      deviceId: session.deviceId,
      challenge: creation.options['challenge'],
    })
    sendParsed(reply, PasskeyOptionsResponseSchema, creation.options)
  })

  app.post('/v1/devices/me/passkeys', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    const body = parseBody(PasskeyRegisterRequestSchema, request.body)
    const attestation = body.attestation as unknown as Record<string, unknown>
    const challenge = challengeFromWebAuthnPayload(attestation)
    if (challenge === null) {
      throw new DomainError('invalid_request', 'attestation does not contain a challenge')
    }
    const registered = await registerPasskey(ctx, {
      deviceId: session.deviceId,
      challenge,
      attestation,
      sourceIp: clientIpOf(request),
    })
    sendParsed(reply, PasskeyRegisterResponseSchema, { passkeyId: registered.passkeyId })
  })

  app.post('/v1/devices/me/recovery-codes', async (request, reply) => {
    const session = await requireStepUp(ctx, config, request)
    parseBody(RecoveryCodesRequestSchema, request.body)
    const issued = await generateRecoveryCodes(ctx, { deviceId: session.deviceId })
    sendParsed(reply, RecoveryCodesResponseSchema, { codes: issued.codes })
  })

  app.delete('/v1/devices/me', async (request, reply) => {
    const session = await requireStepUp(ctx, config, request)
    parseBody(DeviceDeleteRequestSchema, request.body)
    await revokeDevice(ctx, { deviceId: session.deviceId, sourceIp: clientIpOf(request) })
    clearSessionCookie(reply)
    void reply.code(204).send()
  })
}
