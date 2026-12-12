import { z } from 'zod'
import {
  EmptyBodySchema,
  InviteCodeInputSchema,
  InviteIdSchema,
  IsoDateTimeSchema,
  UuidSchema,
} from './common.js'
import { HostStatusSchema } from './hosts.js'

/**
 * Admin endpoints, docs/CONTRACTS.md §2.5. Bearer `ADMIN_TOKEN`; never exposed to
 * the phone UI.
 */

/**
 * Derived invite status. The contract does not spell the enum out; this is the
 * conservative superset the CLI needs (`used` once redeemed, `expired` past
 * `expiresAt`, `revoked` when deleted before use).
 */
export const InviteStatusSchema = z.enum(['active', 'used', 'expired', 'revoked'])

export type InviteStatus = z.infer<typeof InviteStatusSchema>

/* POST /v1/admin/invites */
export const AdminInviteCreateRequestSchema = z.object({
  label: z.string().min(1).max(200).optional(),
  expiresInHours: z
    .number()
    .int()
    .positive()
    .max(24 * 365)
    .optional(),
})

export const AdminInviteCreateResponseSchema = z.object({
  inviteId: InviteIdSchema,
  /** Plaintext invite code; shown exactly once. */
  inviteCode: InviteCodeInputSchema,
  expiresAt: IsoDateTimeSchema.nullable(),
})

export type AdminInviteCreateRequest = z.infer<typeof AdminInviteCreateRequestSchema>
export type AdminInviteCreateResponse = z.infer<typeof AdminInviteCreateResponseSchema>

/* GET /v1/admin/invites */
export const AdminInviteSummarySchema = z.object({
  inviteId: InviteIdSchema,
  label: z.string().nullable(),
  status: InviteStatusSchema,
  expiresAt: IsoDateTimeSchema.nullable(),
  usedAt: IsoDateTimeSchema.nullable(),
  usedByDevice: UuidSchema.nullable(),
})

export type AdminInviteSummary = z.infer<typeof AdminInviteSummarySchema>

export const AdminInviteListResponseSchema = z.object({
  invites: z.array(AdminInviteSummarySchema),
})

export type AdminInviteListResponse = z.infer<typeof AdminInviteListResponseSchema>

/* DELETE /v1/admin/invites/{inviteId} — 204 */
export const AdminInviteDeleteRequestSchema = EmptyBodySchema

/* GET /v1/admin/hosts */
export const AdminHostListResponseSchema = z.object({
  hosts: z.array(HostStatusSchema),
})

export type AdminHostListResponse = z.infer<typeof AdminHostListResponseSchema>

/* DELETE /v1/admin/hosts/{id} — 204 */
export const AdminHostDeleteRequestSchema = EmptyBodySchema
