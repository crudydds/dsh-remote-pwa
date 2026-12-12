/**
 * Host code routes — docs/CONTRACTS.md §2.2.
 *
 * The host half (plugin) asks for a code and polls for the token; the phone
 * looks the code up and approves or denies it. Approval is the moment a binding
 * (and, on the first approval, the host identity) comes into existence.
 *
 * | endpoint | auth | notes |
 * |---|---|---|
 * | `POST /v1/host-codes`                    | none    | 20/h/IP |
 * | `POST /v1/host-codes/lookup`             | session | |
 * | `POST /v1/host-codes/{codeId}/approve`   | session | binds device → host |
 * | `POST /v1/host-codes/{codeId}/deny`      | session | 204 |
 * | `POST /v1/host-codes/{codeId}/token`     | none    | ≥2 s between polls, token once |
 * | `POST /v1/hosts/{id}/host-codes`         | bearer  | add another phone, no new token |
 */

import type { FastifyInstance } from 'fastify'

import {
  HostCodeApproveRequestSchema,
  HostCodeApproveResponseSchema,
  HostCodeCreateRequestSchema,
  HostCodeCreateResponseSchema,
  HostCodeDenyRequestSchema,
  HostCodeLookupRequestSchema,
  HostCodeLookupResponseSchema,
  HostCodeTokenRequestSchema,
  HostCodeTokenClaimedResponseSchema,
  HostCodeTokenPendingResponseSchema,
  HostHostCodeCreateRequestSchema,
  HostHostCodeCreateResponseSchema,
} from '@dsh-link/shared'

import {
  RATE_LIMIT_BUCKETS,
  RATE_LIMITS,
  approveHostCode,
  approveHostCodeForHost,
  claimHostCodeToken,
  createBinding,
  createHostCode,
  createHostCodeForHost,
  denyHostCode,
  lookupHostCode,
} from '../domain/index.js'
import { DomainError } from '../domain/index.js'
import type { DomainContext } from '../domain/index.js'
import type { RouteDeps } from './deps.js'
import { clientIpOf, parseBody, pathParam, sendParsed } from './errors.js'
import {
  enforceRateLimit,
  requireHostToken,
  requireSessionWrite,
} from './auth.js'

/**
 * Find the host an "add another phone" code was minted for.
 *
 * `createHostCodeForHost` (T2) stores `host_name = fqdn` but never `host_id`, and
 * `approveHostCodeForHost` refuses a row without `host_id`. Matching on
 * `host_name` would be unsafe — `POST /v1/host-codes` lets anyone set it — so the
 * association is read from the server-written `host_code.create` audit record,
 * which carries `{ codeId, hostId, kind: 'host_add_device' }`.
 */
async function addDeviceHostIdOf(ctx: DomainContext, codeId: string): Promise<string | null> {
  const rows = await ctx.repos.audit.list({ action: 'host_code.create', limit: 500 })
  for (const row of rows) {
    const detail = row.detail as
      | { codeId?: unknown; hostId?: unknown; kind?: unknown }
      | null
    if (
      detail !== null &&
      detail.kind === 'host_add_device' &&
      detail.codeId === codeId &&
      typeof detail.hostId === 'string'
    ) {
      return detail.hostId
    }
  }
  return null
}

export function registerHostCodeRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const { ctx, config } = deps

  app.post('/v1/host-codes', async (request, reply) => {
    const body = parseBody(HostCodeCreateRequestSchema, request.body)
    await enforceRateLimit(ctx, ctx.clock, {
      bucket: RATE_LIMIT_BUCKETS.hostCodeCreate,
      key: clientIpOf(request),
      ...RATE_LIMITS.hostCodeCreate,
      message: 'too many host code requests from this address',
    })
    const created = await createHostCode(ctx, {
      hostName: body.hostName ?? null,
      clientVersion: body.clientVersion ?? null,
      sourceIp: clientIpOf(request),
    })
    sendParsed(reply, HostCodeCreateResponseSchema, created)
  })

  app.post('/v1/host-codes/lookup', async (request, reply) => {
    await requireSessionWrite(ctx, config, request)
    const body = parseBody(HostCodeLookupRequestSchema, request.body)
    const lookup = await lookupHostCode(ctx, { hostCode: body.hostCode })
    // §12.3: `sourceIp` is diagnostic ("which address asked for this code"), so
    // it is read from the row rather than added to the domain result.
    const row = await ctx.repos.hostCodes.findById(lookup.codeId)
    sendParsed(reply, HostCodeLookupResponseSchema, {
      codeId: lookup.codeId,
      hostName: lookup.hostName,
      expiresAt: lookup.expiresAt,
      status: lookup.status,
      // Optional on the wire: omitted rather than `null` (§12.3).
      ...(row?.sourceIp == null ? {} : { sourceIp: row.sourceIp }),
    })
  })

  app.post('/v1/host-codes/:codeId/approve', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    parseBody(HostCodeApproveRequestSchema, request.body)
    const codeId = pathParam(request, 'codeId')

    // A code minted by an already registered host only adds a binding
    // (`POST /v1/hosts/{id}/host-codes`); a fresh code creates the host.
    const row = await ctx.repos.hostCodes.findById(codeId)
    if (row === null) {
      throw new DomainError('not_found', 'host code not found')
    }

    const addDeviceHostId = row.hostId ?? (await addDeviceHostIdOf(ctx, codeId))
    if (addDeviceHostId !== null) {
      const host = await ctx.repos.hosts.findLiveById(addDeviceHostId)
      if (host === null) throw new DomainError('not_found', 'host not found')
      if (row.hostId !== null) {
        await approveHostCodeForHost(ctx, {
          codeId,
          deviceId: session.deviceId,
          sourceIp: clientIpOf(request),
        })
      } else {
        // Same steps as `approveHostCodeForHost`, but with the host resolved
        // from the audit record because the row has no `host_id`.
        const approved = await ctx.repos.hostCodes.approve(codeId, session.deviceId, host.id)
        if (!approved) throw new DomainError('conflict', 'host code is not pending')
        await createBinding(ctx, {
          deviceId: session.deviceId,
          hostId: host.id,
          sourceIp: clientIpOf(request),
        })
        await ctx.repos.audit.write({
          actorKind: 'device',
          actorId: session.deviceId,
          hostId: host.id,
          action: 'host_code.approve',
          detail: { codeId, hostId: host.id, kind: 'host_add_device' },
          sourceIp: clientIpOf(request),
        })
      }
      sendParsed(reply, HostCodeApproveResponseSchema, {
        hostId: host.id,
        subdomain: host.subdomain,
        fqdn: host.fqdn,
      })
      return
    }

    const approved = await approveHostCode(ctx, {
      codeId,
      deviceId: session.deviceId,
      sourceIp: clientIpOf(request),
    })
    sendParsed(reply, HostCodeApproveResponseSchema, approved)
  })

  app.post('/v1/host-codes/:codeId/deny', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    parseBody(HostCodeDenyRequestSchema, request.body)
    await denyHostCode(ctx, {
      codeId: pathParam(request, 'codeId'),
      deviceId: session.deviceId,
      sourceIp: clientIpOf(request),
    })
    void reply.code(204).send()
  })

  app.post('/v1/host-codes/:codeId/token', async (request, reply) => {
    const codeId = pathParam(request, 'codeId')
    const body = parseBody(HostCodeTokenRequestSchema, request.body)
    // §1 "主机码轮询最短间隔 2 秒": keyed by the code, because the poller is the
    // host holding that code, not an address (NAT would merge several hosts).
    await enforceRateLimit(ctx, ctx.clock, {
      bucket: RATE_LIMIT_BUCKETS.hostCodePoll,
      key: codeId,
      ...RATE_LIMITS.hostCodePoll,
      message: 'polling too fast',
    })
    const result = await claimHostCodeToken(ctx, { codeId, hostSecret: body.hostSecret })
    if (result.status === 'denied') {
      throw new DomainError('forbidden', 'host code was denied')
    }
    if (result.status === 'expired') {
      throw new DomainError('expired', 'host code expired')
    }
    if (result.status === 'pending') {
      // 202: the phone has not approved the code yet (docs/CONTRACTS.md §2.2).
      void reply.code(202)
      sendParsed(reply, HostCodeTokenPendingResponseSchema, { status: 'pending' })
      return
    }
    sendParsed(reply, HostCodeTokenClaimedResponseSchema, {
      hostId: result.hostId,
      subdomain: result.subdomain,
      fqdn: result.fqdn,
      deviceToken: result.deviceToken,
    })
  })

  app.post('/v1/hosts/:id/host-codes', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    await requireHostToken(ctx, request, hostId)
    parseBody(HostHostCodeCreateRequestSchema, request.body)
    const created = await createHostCodeForHost(ctx, {
      hostId,
      sourceIp: clientIpOf(request),
    })
    sendParsed(reply, HostHostCodeCreateResponseSchema, created)
  })
}
