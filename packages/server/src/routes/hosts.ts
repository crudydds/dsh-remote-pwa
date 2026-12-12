/**
 * Host runtime routes — docs/CONTRACTS.md §2.3.
 *
 * Every `bearer` route proves the caller owns the host through
 * `assertHostScope`; another host's id is a 404, never a 403 (§2.3).
 *
 * | endpoint | auth | notes |
 * |---|---|---|
 * | `PUT /v1/hosts/{id}/address`              | bearer | 6/min per host (enforced in the domain) |
 * | `GET /v1/hosts/{id}/status`               | bearer | `HostStatus`, also the heartbeat |
 * | `PUT /v1/hosts/{id}/acme-challenge`       | bearer | writes TXT, waits for the authoritative NS |
 * | `DELETE /v1/hosts/{id}/acme-challenge`    | bearer | 204 |
 * | `PUT /v1/hosts/{id}/certificate`          | bearer | 204, optional `caPem` (§15) |
 * | `GET /v1/hosts/{id}/ca.pem`               | session + binding | root CA PEM, 404 when absent |
 * | `GET /v1/hosts/{id}/bootstrap-keys`        | bearer | §16 device public keys |
 * | `PUT /v1/hosts/{id}/bootstrap`             | bearer | 204, whole-batch ciphertext replace |
 * | `GET /v1/hosts/{id}/bootstrap`             | session + binding | 404 when absent |
 * | `POST /v1/hosts/{id}/probe`               | bearer | `direct` prober + `recordProbe` |
 * | `GET /v1/hosts/{id}/bindings`             | bearer | |
 * | `DELETE /v1/hosts/{id}/bindings/{bindingId}` | bearer | 204 |
 * | `POST /v1/hosts/{hostId}/probe-report`    | session + binding | phone self-check |
 * | `DELETE /v1/hosts/{id}`                   | bearer or session | 204 |
 */

import type { FastifyInstance } from 'fastify'

import {
  AcmeChallengeClearRequestSchema,
  AcmeChallengeSetRequestSchema,
  AcmeChallengeSetResponseSchema,
  BootstrapCiphertextResponseSchema,
  BootstrapKeysResponseSchema,
  BootstrapPutRequestSchema,
  CertificateUpdateRequestSchema,
  HostAddressUpdateRequestSchema,
  HostAddressUpdateResponseSchema,
  HostBindingsResponseSchema,
  HostBindingDeleteRequestSchema,
  HostDeleteRequestSchema,
  HostStatusResponseSchema,
  ProbeReportRequestSchema,
  ProbeRequestSchema,
  ProbeResponseSchema,
  type DnsProvider,
  type ProbeResult,
} from '@dsh-link/shared'

import {
  clearAcmeChallenge,
  deleteHost,
  recordProbe,
  reportHostAddress,
  setAcmeChallenge,
  updateHostCertificate,
  revokeBinding,
} from '../domain/index.js'
import { DomainError } from '../domain/index.js'
import type { RouteDeps } from './deps.js'
import { clientIpOf, parseBody, pathParam, sendParsed } from './errors.js'
import {
  readBearerToken,
  requireHostToken,
  requireSession,
  requireSessionWrite,
} from './auth.js'
import { buildHostStatus } from './views.js'

/** The observation `waitForTxtReport` returns (docs/CONTRACTS.md §11.5). */
interface TxtObservation {
  visible: boolean
  nameservers: string[]
  missing?: string[]
}

/** A `DnsProvider` that also exposes the ACME observation helper. */
type ReportingDnsProvider = DnsProvider & {
  waitForTxtReport?: (
    fqdn: string,
    values: string[],
    timeoutMs: number,
  ) => Promise<TxtObservation>
}

function isoNow(now: number): string {
  return new Date(now).toISOString()
}

export function registerHostRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const { ctx, config, prober } = deps

  /* ---------------------------------------------------------------- */
  /* Address                                                           */
  /* ---------------------------------------------------------------- */

  app.put('/v1/hosts/:id/address', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    const { token } = await requireHostToken(ctx, request, hostId)
    const body = parseBody(HostAddressUpdateRequestSchema, request.body)
    const result = await reportHostAddress(ctx, {
      hostId,
      token,
      ipv6: body.ipv6,
      port: body.port,
      sourceIp: clientIpOf(request),
    })
    sendParsed(reply, HostAddressUpdateResponseSchema, result)
  })

  /* ---------------------------------------------------------------- */
  /* Status                                                            */
  /* ---------------------------------------------------------------- */

  app.get('/v1/hosts/:id/status', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    await requireHostToken(ctx, request, hostId)
    const host = await ctx.repos.hosts.findLiveById(hostId)
    if (host === null) throw new DomainError('not_found', 'host not found')
    sendParsed(reply, HostStatusResponseSchema, await buildHostStatus(ctx, host))
  })

  /* ---------------------------------------------------------------- */
  /* ACME                                                              */
  /* ---------------------------------------------------------------- */

  app.put('/v1/hosts/:id/acme-challenge', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    const { token } = await requireHostToken(ctx, request, hostId)
    const body = parseBody(AcmeChallengeSetRequestSchema, request.body)
    const written = await setAcmeChallenge(ctx, {
      hostId,
      token,
      values: body.values,
      sourceIp: clientIpOf(request),
    })

    const host = await ctx.repos.hosts.findLiveById(hostId)
    if (host === null) throw new DomainError('not_found', 'host not found')

    // The port only promises "written"; ACME needs "visible on every
    // authoritative nameserver" (§11.5). Wait for it and report the NS names.
    const dns = ctx.dns as ReportingDnsProvider | undefined
    let nameservers: string[] = written.nameservers
    if (typeof dns?.waitForTxtReport === 'function') {
      const observation = await dns.waitForTxtReport(
        host.fqdn,
        body.values,
        config.txtWaitTimeoutMs,
      )
      nameservers = observation.nameservers
      if (!observation.visible) {
        ctx.logger.warn('ACME TXT record is not visible yet', {
          hostId,
          fqdn: host.fqdn,
          nameservers: observation.nameservers,
          missing: observation.missing,
        })
        // The response schema only allows `visible: true`; a partial
        // propagation is retryable, so it must not be reported as success.
        throw new DomainError('internal', 'DNS TXT record is not visible yet', {
          details: {
            nameservers: observation.nameservers,
            missing: observation.missing ?? [],
          },
        })
      }
    } else if (!(await ctx.dns?.waitForTxt(host.fqdn, body.values, config.txtWaitTimeoutMs))) {
      throw new DomainError('internal', 'DNS TXT record is not visible yet')
    }

    sendParsed(reply, AcmeChallengeSetResponseSchema, {
      visible: true,
      nameservers,
    })
  })

  app.delete('/v1/hosts/:id/acme-challenge', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    const { token } = await requireHostToken(ctx, request, hostId)
    parseBody(AcmeChallengeClearRequestSchema, request.body)
    await clearAcmeChallenge(ctx, { hostId, token, sourceIp: clientIpOf(request) })
    void reply.code(204).send()
  })

  /* ---------------------------------------------------------------- */
  /* Certificate                                                       */
  /* ---------------------------------------------------------------- */

  app.put('/v1/hosts/:id/certificate', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    const { token } = await requireHostToken(ctx, request, hostId)
    const body = parseBody(CertificateUpdateRequestSchema, request.body)
    await updateHostCertificate(ctx, {
      hostId,
      token,
      notBefore: new Date(body.notBefore),
      notAfter: new Date(body.notAfter),
      caPem: body.caPem,
      sourceIp: clientIpOf(request),
    })
    void reply.code(204).send()
  })

  /**
   * §15.3: hand the local CA certificate to a bound phone.
   *
   * Served over the real `api.<domain>` certificate, so a phone can install the
   * root CA *before* it ever trusts the host. A host the caller is not bound to
   * is a 404, like every other cross-host access (§2.3).
   */
  app.get('/v1/hosts/:id/ca.pem', async (request, reply) => {
    const session = await requireSession(ctx, config, request)
    const hostId = pathParam(request, 'id')
    const binding = await ctx.repos.bindings.findActive(session.deviceId, hostId)
    if (binding === null) throw new DomainError('not_found', 'host not found')
    const host = await ctx.repos.hosts.findLiveById(hostId)
    if (host === null || host.caPem === null) {
      throw new DomainError('not_found', 'CA certificate not available')
    }
    void reply.code(200).type('text/plain; charset=utf-8').send(host.caPem)
  })

  /* ---------------------------------------------------------------- */
  /* Bootstrap token relay (§16)                                       */
  /* ---------------------------------------------------------------- */

  /**
   * §16.2: the plugin fetches the public key of every bound device.
   *
   * A device without a registered §16 key is simply absent, so a host with no
   * such device answers an empty batch rather than an error.
   */
  app.get('/v1/hosts/:id/bootstrap-keys', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    await requireHostToken(ctx, request, hostId)
    const keys = await ctx.repos.bootstrap.listKeysForHost(hostId)
    sendParsed(reply, BootstrapKeysResponseSchema, { keys })
  })

  /**
   * §16.2: the plugin replaces the host's whole ciphertext batch.
   *
   * Only ciphertext is stored, and only ids / counts are logged: the launch
   * token must never reach the server. An item for a device that is not
   * actively bound to this host — or a duplicated device — rejects the whole
   * batch, so a partial upload cannot silently leave a device stale.
   */
  app.put('/v1/hosts/:id/bootstrap', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    await requireHostToken(ctx, request, hostId)
    const body = parseBody(BootstrapPutRequestSchema, request.body)

    const boundDeviceIds = new Set(
      (await ctx.repos.bindings.listByHost(hostId)).map((binding) => binding.deviceId),
    )
    const seen = new Set<string>()
    for (const item of body.items) {
      if (!boundDeviceIds.has(item.deviceId)) {
        throw new DomainError('invalid_request', 'device is not bound to this host', {
          details: { deviceId: item.deviceId },
        })
      }
      if (seen.has(item.deviceId)) {
        throw new DomainError('invalid_request', 'duplicate deviceId in items', {
          details: { deviceId: item.deviceId },
        })
      }
      seen.add(item.deviceId)
    }

    await ctx.repos.bootstrap.replaceForHost(hostId, body.items)
    // Log discipline (§16.2): ids and counts only, never the ciphertext.
    ctx.logger.info('host bootstrap ciphertexts replaced', { hostId, count: body.items.length })
    void reply.code(204).send()
  })

  /**
   * §16.2: the phone fetches its own ciphertext after the host process restarted.
   *
   * Same gate as `ca.pem`: a session that is actively bound to this host. The
   * response carries that device's ciphertext only — never another device's.
   */
  app.get('/v1/hosts/:id/bootstrap', async (request, reply) => {
    const session = await requireSession(ctx, config, request)
    const hostId = pathParam(request, 'id')
    const binding = await ctx.repos.bindings.findActive(session.deviceId, hostId)
    if (binding === null) throw new DomainError('not_found', 'host not found')
    const host = await ctx.repos.hosts.findLiveById(hostId)
    if (host === null) throw new DomainError('not_found', 'host not found')
    const record = await ctx.repos.bootstrap.findForDevice(session.deviceId, hostId)
    if (record === null) {
      throw new DomainError('not_found', 'bootstrap ciphertext not available')
    }
    sendParsed(reply, BootstrapCiphertextResponseSchema, record)
  })

  /* ---------------------------------------------------------------- */
  /* Probe                                                             */
  /* ---------------------------------------------------------------- */

  app.post('/v1/hosts/:id/probe', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    const { token } = await requireHostToken(ctx, request, hostId)
    parseBody(ProbeRequestSchema, request.body)
    const host = await ctx.repos.hosts.findLiveById(hostId)
    if (host === null) throw new DomainError('not_found', 'host not found')

    let result: ProbeResult
    if (host.ipv6 === null || host.port === null) {
      // Nothing to dial yet: not a failure, just "cannot say" (§4).
      result = {
        status: 'unavailable',
        reason: 'address_unknown',
        checkedAt: isoNow(ctx.clock.now()),
        source: 'prober',
      }
    } else {
      result = await prober.probe({
        ipv6: host.ipv6,
        port: host.port,
        servername: host.fqdn,
      })
    }

    await recordProbe(ctx, { hostId, token, result, sourceIp: clientIpOf(request) })
    sendParsed(reply, ProbeResponseSchema, result)
  })

  /* ---------------------------------------------------------------- */
  /* Bindings (host side)                                              */
  /* ---------------------------------------------------------------- */

  app.get('/v1/hosts/:id/bindings', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    await requireHostToken(ctx, request, hostId)
    const bindings = await ctx.repos.bindings.listByHost(hostId)
    sendParsed(reply, HostBindingsResponseSchema, {
      bindings: bindings.map((binding) => ({
        bindingId: binding.id,
        deviceName: binding.deviceName,
        platform: binding.devicePlatform,
        boundAt: binding.boundAt,
      })),
    })
  })

  app.delete('/v1/hosts/:id/bindings/:bindingId', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    await requireHostToken(ctx, request, hostId)
    parseBody(HostBindingDeleteRequestSchema, request.body)
    const bindingId = pathParam(request, 'bindingId')
    const binding = await ctx.repos.bindings.findById(bindingId)
    // A binding of another host is indistinguishable from a missing one.
    if (binding === null || binding.hostId !== hostId) {
      throw new DomainError('not_found', 'binding not found')
    }
    await revokeBinding(ctx, {
      bindingId,
      actorKind: 'host',
      sourceIp: clientIpOf(request),
    })
    void reply.code(204).send()
  })

  /* ---------------------------------------------------------------- */
  /* Phone self-check                                                  */
  /* ---------------------------------------------------------------- */

  app.post('/v1/hosts/:hostId/probe-report', async (request, reply) => {
    const session = await requireSessionWrite(ctx, config, request)
    const hostId = pathParam(request, 'hostId')
    const body = parseBody(ProbeReportRequestSchema, request.body)

    // "session（须有该主机绑定）": a device may only report on its own hosts.
    const binding = await ctx.repos.bindings.findActive(session.deviceId, hostId)
    if (binding === null) throw new DomainError('not_found', 'host not found')

    const result: ProbeResult = {
      status: body.reachable ? 'reachable' : 'unreachable',
      checkedAt: isoNow(ctx.clock.now()),
      source: 'phone',
      ...(body.latencyMs === undefined ? {} : { latencyMs: body.latencyMs }),
      ...(body.reachable ? {} : { reason: 'phone_unreachable' }),
    }

    // The domain's `recordProbe` is token-scoped (host side); the phone proves
    // access through the binding instead, so the write is composed here.
    await ctx.repos.hosts.updateProbeStatus(hostId, result)
    await ctx.repos.audit.write({
      actorKind: 'device',
      actorId: session.deviceId,
      hostId,
      action: 'host.probe',
      detail: { result },
      sourceIp: clientIpOf(request),
    })
    void reply.code(204).send()
  })

  /* ---------------------------------------------------------------- */
  /* Deletion (bearer or session with a binding)                       */
  /* ---------------------------------------------------------------- */

  app.delete('/v1/hosts/:id', async (request, reply) => {
    const hostId = pathParam(request, 'id')
    parseBody(HostDeleteRequestSchema, request.body)
    const authorization = request.headers.authorization
    if (typeof authorization === 'string' && authorization.length > 0) {
      // Host side: the token must own the host.
      const token = readBearerToken(request)
      await requireHostToken(ctx, request, hostId)
      await deleteHost(ctx, { hostId, token, sourceIp: clientIpOf(request) })
    } else {
      // Phone side: a session with a binding may delete it.
      const session = await requireSessionWrite(ctx, config, request)
      await deleteHost(ctx, {
        hostId,
        deviceId: session.deviceId,
        sourceIp: clientIpOf(request),
      })
    }
    void reply.code(204).send()
  })
}
