/**
 * Admin routes — docs/CONTRACTS.md §2.5.
 *
 * Operations only (`Authorization: Bearer <ADMIN_TOKEN>`), never a page. Every
 * response goes through its shared schema, like the public endpoints.
 *
 * | endpoint | notes |
 * |---|---|
 * | `POST /v1/admin/invites`             | plaintext code exactly once |
 * | `GET /v1/admin/invites`              | derived status (§2.5) |
 * | `DELETE /v1/admin/invites/{inviteId}`| unused only |
 * | `GET /v1/admin/hosts`                | `HostStatus[]` |
 * | `DELETE /v1/admin/hosts/{id}`        | DNS + token + bindings |
 */

import type { FastifyInstance } from 'fastify'

import {
  AdminHostDeleteRequestSchema,
  AdminHostListResponseSchema,
  AdminInviteCreateRequestSchema,
  AdminInviteCreateResponseSchema,
  AdminInviteDeleteRequestSchema,
  AdminInviteListResponseSchema,
  type AdminInviteListResponse,
  type InviteStatus,
} from '@dsh-link/shared'

import { createInvite, revokeInvite } from '../domain/index.js'
import { DomainError } from '../domain/index.js'
import type { InviteRow } from '../db/repositories/index.js'
import type { RouteDeps } from './deps.js'
import { clientIpOf, parseBody, pathParam, sendParsed } from './errors.js'
import { requireAdmin } from './auth.js'
import { buildHostStatus } from './views.js'

type AdminInviteSummary = AdminInviteListResponse['invites'][number]

/**
 * Derive the invite status (§2.5: `active | used | expired | revoked`).
 *
 * The schema has no `revoked_at` column, so a revocation is a `used_at` without
 * `used_by_device`: `markUsed` always records the device, `revoke` does not.
 */
export function inviteStatusOf(invite: InviteRow, now: number): InviteStatus {
  if (invite.usedAt !== null) {
    return invite.usedByDevice === null ? 'revoked' : 'used'
  }
  if (invite.expiresAt !== null && Date.parse(invite.expiresAt) <= now) return 'expired'
  return 'active'
}

export function registerAdminRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const { ctx, config } = deps

  app.post('/v1/admin/invites', async (request, reply) => {
    requireAdmin(config, request)
    const body = parseBody(AdminInviteCreateRequestSchema, request.body)
    const created = await createInvite(ctx, {
      label: body.label ?? null,
      expiresInHours: body.expiresInHours ?? null,
    })
    sendParsed(reply, AdminInviteCreateResponseSchema, {
      inviteId: created.inviteId,
      inviteCode: created.inviteCode,
      expiresAt: created.expiresAt,
    })
  })

  app.get('/v1/admin/invites', async (request, reply) => {
    requireAdmin(config, request)
    const rows = await ctx.repos.invites.list()
    const now = ctx.clock.now()
    const invites: AdminInviteSummary[] = rows.map((row) => ({
      inviteId: row.id,
      label: row.label,
      status: inviteStatusOf(row, now),
      expiresAt: row.expiresAt,
      usedAt: row.usedAt,
      usedByDevice: row.usedByDevice,
    }))
    sendParsed(reply, AdminInviteListResponseSchema, { invites })
  })

  app.delete('/v1/admin/invites/:inviteId', async (request, reply) => {
    requireAdmin(config, request)
    parseBody(AdminInviteDeleteRequestSchema, request.body)
    await revokeInvite(ctx, { inviteId: pathParam(request, 'inviteId') })
    void reply.code(204).send()
  })

  app.get('/v1/admin/hosts', async (request, reply) => {
    requireAdmin(config, request)
    const rows = await ctx.repos.hosts.list()
    const hosts = []
    for (const row of rows) hosts.push(await buildHostStatus(ctx, row))
    sendParsed(reply, AdminHostListResponseSchema, { hosts })
  })

  app.delete('/v1/admin/hosts/:id', async (request, reply) => {
    requireAdmin(config, request)
    parseBody(AdminHostDeleteRequestSchema, request.body)
    const hostId = pathParam(request, 'id')
    const host = await ctx.repos.hosts.findLiveById(hostId)
    if (host === null) throw new DomainError('not_found', 'host not found')

    // `deleteHost` (T2) requires a host token or a device binding; an operator
    // has neither, so the same steps are composed here with an admin actor.
    if (ctx.dns !== undefined) {
      await ctx.dns.deleteAaaa(host.fqdn)
      await ctx.dns.clearTxt(host.fqdn)
    }
    const now = new Date(ctx.clock.now())
    await ctx.repos.acmeChallenges.deleteByHost(host.id)
    await ctx.repos.bindings.revokeByHost(host.id, now)
    await ctx.repos.hosts.softDelete(host.id, now)
    await ctx.repos.audit.write({
      actorKind: 'admin',
      actorId: null,
      hostId: host.id,
      action: 'host.delete',
      detail: { hostId: host.id, by: 'admin' },
      sourceIp: clientIpOf(request),
    })
    void reply.code(204).send()
  })
}
