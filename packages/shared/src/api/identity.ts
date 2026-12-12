import { z } from 'zod'
import {
  ChallengeSchema,
  DeviceIdSchema,
  EmptyBodySchema,
  IsoDateTimeSchema,
  PasskeyIdSchema,
} from './common.js'
import {
  PasskeyOptionsSchema,
  WebAuthnAssertionResponseSchema,
  WebAuthnAttestationResponseSchema,
  WebAuthnCreationOptionsSchema,
} from './webauthn.js'

/** Identity endpoints, docs/CONTRACTS.md §2.1. */

export const PlatformSchema = z.string().min(1).max(32)

/** Public device key: ECDSA P-256 JWK (`alg: ES256`), private key never leaves the phone. */
export const PublicKeyJwkSchema = z.looseObject({
  kty: z.literal('EC'),
  crv: z.literal('P-256'),
  x: z.string().min(1),
  y: z.string().min(1),
  alg: z.literal('ES256').optional(),
  use: z.string().optional(),
  key_ops: z.array(z.string()).optional(),
  ext: z.boolean().optional(),
})

export type PublicKeyJwk = z.infer<typeof PublicKeyJwkSchema>

export const DeviceNameSchema = z.string().min(1).max(100)

/* POST /v1/invites/redeem */
export const InviteRedeemRequestSchema = z.object({
  inviteCode: z.string().min(1).max(128),
  deviceName: DeviceNameSchema,
  publicKeyJwk: PublicKeyJwkSchema,
  platform: PlatformSchema,
})

export const InviteRedeemResponseSchema = z.object({
  deviceId: DeviceIdSchema,
  challenge: ChallengeSchema,
  expiresAt: IsoDateTimeSchema,
})

export type InviteRedeemRequest = z.infer<typeof InviteRedeemRequestSchema>
export type InviteRedeemResponse = z.infer<typeof InviteRedeemResponseSchema>

/* POST /v1/auth/challenge */
export const AuthChallengeRequestSchema = z.object({
  deviceId: DeviceIdSchema,
})

export const AuthChallengeResponseSchema = z.object({
  challenge: ChallengeSchema,
  expiresAt: IsoDateTimeSchema,
})

export type AuthChallengeRequest = z.infer<typeof AuthChallengeRequestSchema>
export type AuthChallengeResponse = z.infer<typeof AuthChallengeResponseSchema>

/* POST /v1/auth/device */
export const AuthDeviceRequestSchema = z.object({
  deviceId: DeviceIdSchema,
  challenge: ChallengeSchema,
  /** ECDSA-SHA256 over the UTF-8 bytes of `challenge`, base64url encoded. */
  signature: z.string().min(1),
})

export const AuthDeviceResponseSchema = z.object({
  passkeyRequired: z.literal(true),
  passkeyOptions: PasskeyOptionsSchema,
})

export type AuthDeviceRequest = z.infer<typeof AuthDeviceRequestSchema>
export type AuthDeviceResponse = z.infer<typeof AuthDeviceResponseSchema>

/**
 * POST /v1/auth/passkey/verify
 *
 * `attestation` registers the first Passkey for a device that has none,
 * `assertion` verifies an existing one. Exactly one of the two is present.
 */
export const PasskeyVerifyRequestSchema = z.union([
  z.object({
    deviceId: DeviceIdSchema,
    challenge: ChallengeSchema,
    attestation: WebAuthnAttestationResponseSchema,
  }),
  z.object({
    deviceId: DeviceIdSchema,
    challenge: ChallengeSchema,
    assertion: WebAuthnAssertionResponseSchema,
  }),
])

export const PasskeyVerifyResponseSchema = z.object({
  sessionExpiresAt: IsoDateTimeSchema,
})

export type PasskeyVerifyRequest = z.infer<typeof PasskeyVerifyRequestSchema>
export type PasskeyVerifyResponse = z.infer<typeof PasskeyVerifyResponseSchema>

/* POST /v1/devices/me/passkeys/options */
export const PasskeyOptionsRequestSchema = EmptyBodySchema

export const PasskeyOptionsResponseSchema = WebAuthnCreationOptionsSchema

export type PasskeyOptionsResponse = z.infer<typeof PasskeyOptionsResponseSchema>

/* POST /v1/devices/me/passkeys */
export const PasskeyRegisterRequestSchema = z.object({
  attestation: WebAuthnAttestationResponseSchema,
})

export const PasskeyRegisterResponseSchema = z.object({
  passkeyId: PasskeyIdSchema,
})

export type PasskeyRegisterRequest = z.infer<typeof PasskeyRegisterRequestSchema>
export type PasskeyRegisterResponse = z.infer<typeof PasskeyRegisterResponseSchema>

/* POST /v1/devices/me/recovery-codes */
export const RecoveryCodesRequestSchema = EmptyBodySchema

export const RecoveryCodesResponseSchema = z.object({
  codes: z.array(z.string().min(1)).min(1),
})

export type RecoveryCodesResponse = z.infer<typeof RecoveryCodesResponseSchema>

/**
 * POST /v1/auth/recover
 *
 * Rotates the device public key in place (same `deviceId`), revokes all sessions and
 * Passkeys, keeps bindings. The response has the same shape as invite redemption.
 */
export const AuthRecoverRequestSchema = z.object({
  recoveryCode: z.string().min(1).max(128),
  deviceName: DeviceNameSchema,
  publicKeyJwk: PublicKeyJwkSchema,
  platform: PlatformSchema,
})

export const AuthRecoverResponseSchema = InviteRedeemResponseSchema

export type AuthRecoverRequest = z.infer<typeof AuthRecoverRequestSchema>
export type AuthRecoverResponse = z.infer<typeof AuthRecoverResponseSchema>

/* DELETE /v1/devices/me — 204, no body */
export const DeviceDeleteRequestSchema = EmptyBodySchema

/* GET /v1/devices/me */
export const DeviceMeResponseSchema = z.object({
  deviceId: DeviceIdSchema,
  name: z.string(),
  platform: z.string(),
  passkeys: z.number().int().nonnegative(),
  hasRecoveryCodes: z.boolean(),
})

export type DeviceMeResponse = z.infer<typeof DeviceMeResponseSchema>
