import { z } from 'zod'

/**
 * WebAuthn payloads (docs/CONTRACTS.md §2.1).
 *
 * These are produced by `@simplewebauthn/server` on the server and consumed by
 * `navigator.credentials.*` in the browser, so they are intentionally *loose*
 * objects: unknown fields (future extensions, `hints`, ...) must pass through
 * untouched instead of being stripped by validation.
 */

export const WebAuthnCredentialDescriptorSchema = z.looseObject({
  id: z.string(),
  type: z.literal('public-key'),
  transports: z.array(z.string()).optional(),
})

export type WebAuthnCredentialDescriptor = z.infer<typeof WebAuthnCredentialDescriptorSchema>

export const WebAuthnAuthenticatorSelectionSchema = z.looseObject({
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  residentKey: z.enum(['discouraged', 'preferred', 'required']).optional(),
  requireResidentKey: z.boolean().optional(),
  userVerification: z.enum(['discouraged', 'preferred', 'required']).optional(),
})

export const WebAuthnUserVerificationSchema = z.enum(['discouraged', 'preferred', 'required'])

/** `navigator.credentials.create({ publicKey })` options. */
export const WebAuthnCreationOptionsSchema = z.looseObject({
  challenge: z.string(),
  rp: z.looseObject({
    id: z.string().optional(),
    name: z.string(),
  }),
  user: z.looseObject({
    id: z.string(),
    name: z.string(),
    displayName: z.string(),
  }),
  pubKeyCredParams: z
    .array(
      z.looseObject({
        type: z.literal('public-key'),
        alg: z.number().int(),
      }),
    )
    .min(1),
  timeout: z.number().positive().optional(),
  excludeCredentials: z.array(WebAuthnCredentialDescriptorSchema).optional(),
  authenticatorSelection: WebAuthnAuthenticatorSelectionSchema.optional(),
  attestation: z.enum(['none', 'indirect', 'direct', 'enterprise']).optional(),
  extensions: z.record(z.string(), z.unknown()).optional(),
  hints: z.array(z.string()).optional(),
})

export type WebAuthnCreationOptions = z.infer<typeof WebAuthnCreationOptionsSchema>

/** `navigator.credentials.get({ publicKey })` options. */
export const WebAuthnRequestOptionsSchema = z.looseObject({
  challenge: z.string(),
  rpId: z.string().optional(),
  timeout: z.number().positive().optional(),
  allowCredentials: z.array(WebAuthnCredentialDescriptorSchema).optional(),
  userVerification: WebAuthnUserVerificationSchema.optional(),
  extensions: z.record(z.string(), z.unknown()).optional(),
  hints: z.array(z.string()).optional(),
})

export type WebAuthnRequestOptions = z.infer<typeof WebAuthnRequestOptionsSchema>

/**
 * `passkeyOptions` returned by `POST /v1/auth/device` can be creation options (the
 * device has no Passkey yet) or request options (it does). The contract does not
 * name a separate authentication-options endpoint, hence the union.
 */
export const PasskeyOptionsSchema = z.union([
  WebAuthnCreationOptionsSchema,
  WebAuthnRequestOptionsSchema,
])

export type PasskeyOptions = z.infer<typeof PasskeyOptionsSchema>

/** Registration response JSON (`navigator.credentials.create` result). */
export const WebAuthnAttestationResponseSchema = z.looseObject({
  id: z.string(),
  rawId: z.string(),
  type: z.literal('public-key'),
  response: z.looseObject({
    clientDataJSON: z.string(),
    attestationObject: z.string(),
    transports: z.array(z.string()).optional(),
    authenticatorData: z.string().optional(),
    publicKey: z.string().optional(),
    publicKeyAlgorithm: z.number().optional(),
  }),
  clientExtensionResults: z.record(z.string(), z.unknown()).optional(),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
})

export type WebAuthnAttestationResponse = z.infer<typeof WebAuthnAttestationResponseSchema>

/** Authentication response JSON (`navigator.credentials.get` result). */
export const WebAuthnAssertionResponseSchema = z.looseObject({
  id: z.string(),
  rawId: z.string(),
  type: z.literal('public-key'),
  response: z.looseObject({
    clientDataJSON: z.string(),
    authenticatorData: z.string(),
    signature: z.string(),
    // Browsers serialise `AuthenticatorAssertionResponse.toJSON()` with
    // `userHandle: null` for a discoverable-less login; our own web client omits
    // the field, but rejecting `null` made every real browser assertion fail
    // validation with 400 (caught by the T8 e2e).
    userHandle: z.string().nullish(),
  }),
  clientExtensionResults: z.record(z.string(), z.unknown()).optional(),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
})

export type WebAuthnAssertionResponse = z.infer<typeof WebAuthnAssertionResponseSchema>
