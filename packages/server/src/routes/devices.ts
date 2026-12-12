/**
 * Phone-side routes — docs/CONTRACTS.md §2.4.
 *
 * | endpoint | auth | notes |
 * |---|---|---|
 * | `GET /v1/devices/me/hosts`        | session | `bindingId` included (§12.3) |
 * | `POST /v1/devices/me/bootstrap-key` | session | overwrites §16 RSA-OAEP key, 204 |
 * | `DELETE /v1/bindings/{bindingId}` | session | removes the record only (§6) |
 */

import type { FastifyInstance } from 'fastify'

import {
  BindingDeleteRequestSchema,
  BootstrapPublicKeyRequestSchema,
  DeviceHostsResponseSchema,
} from '@dsh-link/shared'

import { DomainError, revokeBinding } from '../domain/index.js'
import type { RouteDeps } from './deps.js'
import { clientIpOf, parseBody, pathParam, sendParsed } from './errors.js'
import { requireSession, requireSessionWrite } from './auth.js'
import { buildDeviceHostSummary } from './views.js'

export function registerDeviceRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const { ctx, config } = deps

  app.get('/v1/devices/me/hosts', async (request, reply) => {
    const session = await requireSession(ctx, config, request)
    const bindings = await ctx.repos.bindings.listByDevice(session.deviceId)
    const hosts = []
    for (const binding of bindings) {
      const host = await ctx.repos.hosts.findLiveById(binding.hostId)
      if (host === null) continue // deleted host: the binding is gone too
      hosts.push(buildDeviceHostSummary(ctx, host, binding.id))
    }
    sendParsed(reply, DeviceHostsResponseSchema, { hosts })
  })

  /**
   * §16.2: the phone registers the public half of its dedicated RSA-OAEP key.
   *
   * Overwrite semantics: every launch replaces the previous key, so a device
   * keeps one `deviceId` and the plugin always encrypts to the newest key. Only
   * the device itself can set it (a session write, so Origin/CSRF is enforced
   * like every other write endpoint), and only a public key is stored.
   */
  app.post('/v1/devices/me/bootstrap-key', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    const body = parseBody(BootstrapPublicKeyRequestSchema, request.body)
    const updated = await ctx.repos.devices.setBootstrapPublicKey(
      session.deviceId,
      body.publicKeySpkiB64url,
    )
    if (!updated) throw new DomainError('not_found', 'device not found')
    // Log discipline (§16.2): the key material never reaches the log.
    ctx.logger.info('device bootstrap key stored', { deviceId: session.deviceId })
    void reply.code(204).send()
  })

  app.delete('/v1/bindings/:bindingId', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    parseBody(BindingDeleteRequestSchema, request.body)
    const bindingId = pathParam(request, 'bindingId')
    const binding = await ctx.repos.bindings.findById(bindingId)
    // Someone else's binding is reported as missing (no cross-device oracle).
    if (binding === null || binding.deviceId !== session.deviceId) {
      throw new DomainError('not_found', 'binding not found')
    }
    await revokeBinding(ctx, {
      bindingId,
      actorKind: 'device',
      sourceIp: clientIpOf(request),
    })
    void reply.code(204).send()
  })
}
