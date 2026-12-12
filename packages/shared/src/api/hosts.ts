import { z } from 'zod'
import {
  BindingIdSchema,
  EmptyBodySchema,
  FqdnSchema,
  GlobalUnicastIPv6Schema,
  HostIdSchema,
  IPv6AddressSchema,
  IsoDateTimeSchema,
  PortSchema,
  SubdomainSchema,
} from './common.js'

/** Host runtime endpoints, docs/CONTRACTS.md §2.3. */

export const ProbeStatusSchema = z.enum(['reachable', 'unreachable', 'unavailable'])

export const ProbeSourceSchema = z.enum(['prober', 'phone'])

/**
 * `ProbeResult` from the contract: `{ status, latencyMs?, reason?, checkedAt, source }`.
 * `unavailable` (prober not configured, phone never checked) is not a failure.
 */
export const ProbeResultSchema = z.object({
  status: ProbeStatusSchema,
  latencyMs: z.number().nonnegative().optional(),
  reason: z.string().optional(),
  checkedAt: IsoDateTimeSchema,
  source: ProbeSourceSchema,
})

export type ProbeResult = z.infer<typeof ProbeResultSchema>

/**
 * `HostStatus` from the contract. Fields backed by nullable columns (§3) are
 * nullable: a host that has never reported an address has no `ipv6`, no `port` and
 * no certificate dates yet.
 */
export const HostStatusSchema = z.object({
  hostId: HostIdSchema,
  subdomain: SubdomainSchema,
  fqdn: FqdnSchema,
  ipv6: IPv6AddressSchema.nullable(),
  port: PortSchema.nullable(),
  lastSeenAt: IsoDateTimeSchema.nullable(),
  certNotBefore: IsoDateTimeSchema.nullable(),
  certNotAfter: IsoDateTimeSchema.nullable(),
  probe: ProbeResultSchema.nullable(),
  bindings: z.number().int().nonnegative(),
})

export type HostStatus = z.infer<typeof HostStatusSchema>

/* PUT /v1/hosts/{id}/address */
export const HostAddressUpdateRequestSchema = z.object({
  ipv6: GlobalUnicastIPv6Schema,
  port: PortSchema,
})

export const HostAddressUpdateResponseSchema = z.object({
  changed: z.boolean(),
  fqdn: FqdnSchema,
  ttl: z.number().int().positive(),
  /** Null when no DNS is written (`DNS_PROVIDER=none`, §15.3). */
  dnsUpdatedAt: IsoDateTimeSchema.nullable(),
})

export type HostAddressUpdateRequest = z.infer<typeof HostAddressUpdateRequestSchema>
export type HostAddressUpdateResponse = z.infer<typeof HostAddressUpdateResponseSchema>

/* GET /v1/hosts/{id}/status */
export const HostStatusResponseSchema = HostStatusSchema

/* PUT /v1/hosts/{id}/acme-challenge */
export const AcmeChallengeSetRequestSchema = z.object({
  values: z.array(z.string().min(1).max(255)).min(1),
})

export const AcmeChallengeSetResponseSchema = z.object({
  visible: z.literal(true),
  nameservers: z.array(z.string().min(1)),
})

export type AcmeChallengeSetRequest = z.infer<typeof AcmeChallengeSetRequestSchema>
export type AcmeChallengeSetResponse = z.infer<typeof AcmeChallengeSetResponseSchema>

/* DELETE /v1/hosts/{id}/acme-challenge — 204 */
export const AcmeChallengeClearRequestSchema = EmptyBodySchema

/* PUT /v1/hosts/{id}/certificate — 204 */
export const CertificateUpdateRequestSchema = z
  .object({
    notBefore: IsoDateTimeSchema,
    notAfter: IsoDateTimeSchema,
    /** §15: local private CA certificate (PEM) for the phone to install. */
    caPem: z.string().max(16384).optional(),
  })
  .refine((value) => Date.parse(value.notAfter) > Date.parse(value.notBefore), {
    message: 'notAfter must be after notBefore',
    path: ['notAfter'],
  })

export type CertificateUpdateRequest = z.infer<typeof CertificateUpdateRequestSchema>

/* GET /v1/hosts/{id}/ca.pem — the local CA certificate, `text/plain` PEM (§15.3) */
export const HostCaPemResponseSchema = z.string().max(16384)

export type HostCaPemResponse = z.infer<typeof HostCaPemResponseSchema>

/* POST /v1/hosts/{id}/probe */
export const ProbeRequestSchema = EmptyBodySchema

export const ProbeResponseSchema = ProbeResultSchema

export type ProbeResponse = z.infer<typeof ProbeResponseSchema>

/* GET /v1/hosts/{id}/bindings */
export const HostBindingSummarySchema = z.object({
  bindingId: BindingIdSchema,
  deviceName: z.string(),
  platform: z.string(),
  boundAt: IsoDateTimeSchema,
})

export type HostBindingSummary = z.infer<typeof HostBindingSummarySchema>

export const HostBindingsResponseSchema = z.object({
  bindings: z.array(HostBindingSummarySchema),
})

export type HostBindingsResponse = z.infer<typeof HostBindingsResponseSchema>

/* DELETE /v1/hosts/{id}/bindings/{bindingId} — 204 */
export const HostBindingDeleteRequestSchema = EmptyBodySchema

/* POST /v1/hosts/{hostId}/probe-report — 204 */
export const ProbeReportRequestSchema = z.object({
  reachable: z.boolean(),
  latencyMs: z.number().nonnegative().optional(),
})

export type ProbeReportRequest = z.infer<typeof ProbeReportRequestSchema>

/* DELETE /v1/hosts/{id} — 204 */
export const HostDeleteRequestSchema = EmptyBodySchema
