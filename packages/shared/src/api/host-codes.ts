import { z } from 'zod'
import { buildFqdn, normalizeHostCode } from '../codes.js'
import {
  EmptyBodySchema,
  FqdnSchema,
  HostCodeIdSchema,
  HostCodeInputSchema,
  HostCodeSchema,
  HostIdSchema,
  IsoDateTimeSchema,
  SecretSchema,
  SubdomainSchema,
} from './common.js'

/** Host code (device authorization) endpoints, docs/CONTRACTS.md §2.2. */

export const HostCodeStatusSchema = z.enum([
  'pending',
  'approved',
  'denied',
  'expired',
  'claimed',
])

export type HostCodeStatus = z.infer<typeof HostCodeStatusSchema>

export const HostNameSchema = z.string().min(1).max(100)

/* POST /v1/host-codes */
export const HostCodeCreateRequestSchema = z.object({
  hostName: HostNameSchema.optional(),
  clientVersion: z.string().min(1).max(64).optional(),
})

export const HostCodeCreateResponseSchema = z.object({
  codeId: HostCodeIdSchema,
  /** 256-bit secret, returned once; the server stores only its hash. */
  hostSecret: SecretSchema,
  hostCode: HostCodeSchema,
  verificationUri: z.url(),
  expiresAt: IsoDateTimeSchema,
  pollIntervalMs: z.number().int().positive(),
})

export type HostCodeCreateRequest = z.infer<typeof HostCodeCreateRequestSchema>
export type HostCodeCreateResponse = z.infer<typeof HostCodeCreateResponseSchema>

/* POST /v1/host-codes/lookup */
export const HostCodeLookupRequestSchema = z.object({
  hostCode: HostCodeInputSchema,
})

export const HostCodeLookupResponseSchema = z.object({
  codeId: HostCodeIdSchema,
  hostName: z.string().nullable(),
  expiresAt: IsoDateTimeSchema,
  status: HostCodeStatusSchema,
  /** §12.3: the address that requested the code (diagnostic, may be absent). */
  sourceIp: z.string().optional(),
})

export type HostCodeLookupRequest = z.infer<typeof HostCodeLookupRequestSchema>
export type HostCodeLookupResponse = z.infer<typeof HostCodeLookupResponseSchema>

/* POST /v1/host-codes/{codeId}/approve */
export const HostCodeApproveRequestSchema = EmptyBodySchema

export const HostCodeApproveResponseSchema = z.object({
  hostId: HostIdSchema,
  subdomain: SubdomainSchema,
  fqdn: FqdnSchema,
})

export type HostCodeApproveResponse = z.infer<typeof HostCodeApproveResponseSchema>

/* POST /v1/host-codes/{codeId}/deny — 204 */
export const HostCodeDenyRequestSchema = EmptyBodySchema

/* POST /v1/host-codes/{codeId}/token */
export const HostCodeTokenRequestSchema = z.object({
  hostSecret: SecretSchema,
})

/** 202 while the phone has not approved the code yet. */
export const HostCodeTokenPendingResponseSchema = z.object({
  status: z.literal('pending'),
})

/** 200 on the first successful poll after approval; `deviceToken` is returned once. */
export const HostCodeTokenClaimedResponseSchema = z.object({
  hostId: HostIdSchema,
  subdomain: SubdomainSchema,
  fqdn: FqdnSchema,
  deviceToken: SecretSchema,
})

export const HostCodeTokenResponseSchema = z.union([
  HostCodeTokenPendingResponseSchema,
  HostCodeTokenClaimedResponseSchema,
])

export type HostCodeTokenRequest = z.infer<typeof HostCodeTokenRequestSchema>
export type HostCodeTokenPendingResponse = z.infer<typeof HostCodeTokenPendingResponseSchema>
export type HostCodeTokenClaimedResponse = z.infer<typeof HostCodeTokenClaimedResponseSchema>
export type HostCodeTokenResponse = z.infer<typeof HostCodeTokenResponseSchema>

/* POST /v1/hosts/{id}/host-codes — add another phone to an already registered host */
export const HostHostCodeCreateRequestSchema = EmptyBodySchema

export const HostHostCodeCreateResponseSchema = z.object({
  codeId: HostCodeIdSchema,
  hostCode: HostCodeSchema,
  verificationUri: z.url(),
  expiresAt: IsoDateTimeSchema,
})

export type HostHostCodeCreateResponse = z.infer<typeof HostHostCodeCreateResponseSchema>

/**
 * Helpers shared by server domain code and tests.
 */

/** Normalize a scanned/typed host code and echo its canonical form. */
export function canonicalHostCode(input: string): string | null {
  return normalizeHostCode(input)
}

/** `fqdn = <subdomain>.<baseDomain>`, or `null` when either part is invalid. */
export function hostFqdn(subdomain: string, baseDomain: string): string | null {
  return buildFqdn(subdomain, baseDomain)
}
