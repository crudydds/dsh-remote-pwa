/**
 * Host runtime route tests — docs/CONTRACTS.md §2.3 (and the §2.2 add-device flow).
 *
 * The bearer token is the only credential here, so the cross-host 404 rule gets
 * its own dedicated assertions.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { CertificateUpdateRequestSchema } from '@dsh-link/shared'

import { NullDnsProvider } from '../../src/dns/index.js'

import {
  bearer,
  cookieFor,
  createRouteTestContext,
  csrfHeaders,
  seedDevice,
  seedHost,
  seedSession,
  type RouteTestContext,
} from './helpers.js'

const GLOBAL_IPV6 = '2a00:1450:4001:81b::200e'

const CA_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'MIIBszCCAVmgAwIBAgIUQ2FsaWZvcm5pYUNBMBQGA1UEAwwNZHNoLWxpbmstY2E=',
  '-----END CERTIFICATE-----',
  '',
].join('\n')

let harness: RouteTestContext

beforeEach(async () => {
  harness = await createRouteTestContext()
})

afterEach(async () => {
  await harness.cleanup()
})

describe('host address', () => {
  it('reports an address, writes DNS and is idempotent', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const first = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      headers: bearer(host.token),
      payload: { ipv6: GLOBAL_IPV6, port: 8443 },
    })
    expect(first.statusCode).toBe(200)
    expect(first.json()).toMatchObject({
      changed: true,
      fqdn: host.fqdn,
      ttl: 60,
    })
    expect(harness.harness.dns.aaaa).toEqual([
      { fqdn: host.fqdn, ipv6: GLOBAL_IPV6, ttl: 60 },
    ])

    const second = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      headers: bearer(host.token),
      payload: { ipv6: GLOBAL_IPV6.toUpperCase(), port: 8443 },
    })
    expect(second.json().changed).toBe(false)
    expect(harness.harness.dns.aaaa).toHaveLength(1)
  })

  it('rejects a token for another host with 404', async () => {
    const first = await seedHost(harness.harness, 'token-a')
    const second = await seedHost(harness.harness, 'token-b')
    const response = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${second.id}/address`,
      headers: bearer(first.token),
      payload: { ipv6: GLOBAL_IPV6, port: 8443 },
    })
    expect(response.statusCode).toBe(404)
    expect(harness.harness.dns.aaaa).toHaveLength(0)
    expect((await harness.harness.repos.hosts.findById(second.id))?.ipv6).toBeNull()
  })

  it('requires a bearer token', async () => {
    const host = await seedHost(harness.harness)
    const response = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      payload: { ipv6: GLOBAL_IPV6, port: 8443 },
    })
    expect(response.statusCode).toBe(401)
  })

  it('rate limits the seventh report in a minute with Retry-After', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const response = await harness.app.inject({
        method: 'PUT',
        url: `/v1/hosts/${host.id}/address`,
        headers: bearer(host.token),
        payload: { ipv6: GLOBAL_IPV6, port: 8443 },
      })
      expect(response.statusCode).toBe(200)
    }
    const limited = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      headers: bearer(host.token),
      payload: { ipv6: GLOBAL_IPV6, port: 8443 },
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.json().error.code).toBe('rate_limited')
    expect(limited.headers['retry-after']).toBe('60')
  })

  it('skips DNS and reports dnsUpdatedAt null when DNS_PROVIDER=none (§15.3)', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const none = new NullDnsProvider()
    const upsertAaaa = vi.spyOn(none, 'upsertAaaa')
    const deleteAaaa = vi.spyOn(none, 'deleteAaaa')
    harness.harness.ctx.dns = none

    const first = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      headers: bearer(host.token),
      payload: { ipv6: GLOBAL_IPV6, port: 8443 },
    })
    expect(first.statusCode).toBe(200)
    expect(first.json()).toMatchObject({
      changed: true,
      fqdn: host.fqdn,
      ttl: 60,
      dnsUpdatedAt: null,
    })

    const second = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      headers: bearer(host.token),
      payload: { ipv6: GLOBAL_IPV6, port: 8443 },
    })
    expect(second.statusCode).toBe(200)
    expect(second.json()).toMatchObject({ changed: false, dnsUpdatedAt: null })

    // No provider write happened, the fake provider was never reached, and the
    // audit / address semantics are unchanged.
    expect(upsertAaaa).not.toHaveBeenCalled()
    expect(deleteAaaa).not.toHaveBeenCalled()
    expect(harness.harness.dns.aaaa).toHaveLength(0)
    expect((await harness.harness.repos.hosts.findById(host.id))?.ipv6).toBe(GLOBAL_IPV6)
    expect(await harness.harness.repos.audit.countByAction('host.address_change')).toBe(1)
  })
})

describe('host status', () => {
  it('returns HostStatus with nullable fields before any report', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/status`,
      headers: bearer(host.token),
    })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toMatchObject({
      hostId: host.id,
      subdomain: host.subdomain,
      fqdn: host.fqdn,
      ipv6: null,
      port: null,
      lastSeenAt: null,
      certNotBefore: null,
      certNotAfter: null,
      probe: null,
      bindings: 0,
    })
  })
})

describe('ACME challenge', () => {
  it('writes and clears the TXT record', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const set = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/acme-challenge`,
      headers: bearer(host.token),
      payload: { values: ['token-one'] },
    })
    expect(set.statusCode).toBe(200)
    expect(set.json()).toEqual({ visible: true, nameservers: [] })
    expect(harness.harness.dns.txt).toEqual([{ fqdn: host.fqdn, values: ['token-one'] }])

    const clear = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${host.id}/acme-challenge`,
      headers: bearer(host.token),
    })
    expect(clear.statusCode).toBe(204)
    expect(harness.harness.dns.cleared).toEqual([host.fqdn])
  })

  it('rejects an empty value list', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/acme-challenge`,
      headers: bearer(host.token),
      payload: { values: [] },
    })
    expect(response.statusCode).toBe(400)
  })
})

describe('certificate', () => {
  it('stores a validity window and rejects an inverted one', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const ok = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/certificate`,
      headers: bearer(host.token),
      payload: { notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2026-04-01T00:00:00.000Z' },
    })
    expect(ok.statusCode).toBe(204)

    const inverted = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/certificate`,
      headers: bearer(host.token),
      payload: { notBefore: '2026-04-01T00:00:00.000Z', notAfter: '2026-01-01T00:00:00.000Z' },
    })
    expect(inverted.statusCode).toBe(400)
    expect(inverted.json().error.code).toBe('invalid_request')
  })

  it('stores the uploaded CA PEM without leaking it into the audit detail', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/certificate`,
      headers: bearer(host.token),
      payload: {
        notBefore: '2026-01-01T00:00:00.000Z',
        notAfter: '2026-04-01T00:00:00.000Z',
        caPem: CA_PEM,
      },
    })
    expect(response.statusCode).toBe(204)
    expect((await harness.harness.repos.hosts.findById(host.id))?.caPem).toBe(CA_PEM)

    const audits = await harness.harness.raw<{ detail: unknown }>(
      "SELECT detail FROM audit_log WHERE action = 'host.cert_update'",
    )
    expect(audits).toHaveLength(1)
    expect(JSON.stringify(audits[0]?.detail)).not.toContain('BEGIN CERTIFICATE')
  })

  it('bounds the CA PEM at 16 KiB in the schema', () => {
    const base = { notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2026-04-01T00:00:00.000Z' }
    expect(() =>
      CertificateUpdateRequestSchema.parse({ ...base, caPem: 'x'.repeat(16_385) }),
    ).toThrow()
    expect(CertificateUpdateRequestSchema.parse({ ...base, caPem: 'x'.repeat(16_384) }).caPem).toHaveLength(
      16_384,
    )
  })
})

describe('ca.pem', () => {
  it('serves the CA PEM to a bound device as text/plain', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '77777777-7777-4777-8777-777777777777',
      deviceId,
      hostId: host.id,
    })
    await harness.harness.repos.hosts.updateCertificate(
      host.id,
      new Date('2026-01-01T00:00:00.000Z'),
      new Date('2026-04-01T00:00:00.000Z'),
      CA_PEM,
    )
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/ca.pem`,
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(200)
    expect(response.headers['content-type']).toBe('text/plain; charset=utf-8')
    expect(response.body).toBe(CA_PEM)
  })

  it('answers 404 when the device is not bound to the host', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.hosts.updateCertificate(
      host.id,
      new Date('2026-01-01T00:00:00.000Z'),
      new Date('2026-04-01T00:00:00.000Z'),
      CA_PEM,
    )
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/ca.pem`,
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(404)
  })

  it('answers 404 when the host never uploaded a CA', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '88888888-8888-4888-8888-888888888888',
      deviceId,
      hostId: host.id,
    })
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/ca.pem`,
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(404)
  })

  it('requires a session cookie', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/ca.pem`,
    })
    expect(response.statusCode).toBe(401)
  })
})

describe('probe', () => {
  it('probes the reported address and persists the result', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.hosts.updateAddress(
      host.id,
      GLOBAL_IPV6,
      8443,
      new Date(harness.harness.clock.now()),
    )
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${host.id}/probe`,
      headers: bearer(host.token),
      payload: {},
    })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toMatchObject({ status: 'reachable', source: 'prober', latencyMs: 12 })
    expect(harness.prober.calls).toEqual([
      { ipv6: GLOBAL_IPV6, port: 8443, servername: host.fqdn },
    ])

    const stored = await harness.harness.repos.hosts.findById(host.id)
    expect(stored?.probeStatus).toMatchObject({ status: 'reachable', source: 'prober' })
    expect(await harness.harness.repos.audit.countByAction('host.probe')).toBe(1)
  })

  it('answers unavailable when the host has not reported an address', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${host.id}/probe`,
      headers: bearer(host.token),
      payload: {},
    })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toMatchObject({
      status: 'unavailable',
      reason: 'address_unknown',
      source: 'prober',
    })
    expect(harness.prober.calls).toHaveLength(0)
  })

  it('records a phone self-check for a bound host', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '22222222-2222-4222-8222-222222222222',
      deviceId,
      hostId: host.id,
    })
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${host.id}/probe-report`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { reachable: true, latencyMs: 33 },
    })
    expect(response.statusCode).toBe(204)

    const stored = await harness.harness.repos.hosts.findById(host.id)
    expect(stored?.probeStatus).toMatchObject({
      status: 'reachable',
      latencyMs: 33,
      source: 'phone',
    })
    expect(await harness.harness.repos.audit.countByAction('host.probe')).toBe(1)
  })

  it('refuses a probe report for an unbound host', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${host.id}/probe-report`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { reachable: true },
    })
    expect(response.statusCode).toBe(404)
  })
})

describe('bindings', () => {
  it('lists the bound phones with their metadata', async () => {
    const deviceId = await seedDevice(harness.harness, 'Pixel 8', 'android')
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '33333333-3333-4333-8333-333333333333',
      deviceId,
      hostId: host.id,
    })
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bindings`,
      headers: bearer(host.token),
    })
    expect(response.statusCode).toBe(200)
    expect(response.json().bindings).toEqual([
      {
        bindingId: '33333333-3333-4333-8333-333333333333',
        deviceName: 'Pixel 8',
        platform: 'android',
        boundAt: expect.any(String),
      },
    ])
  })

  it('deletes a binding from the host side and 404s another host binding', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    const other = await seedHost(harness.harness, 'token-b')
    const bindingId = '44444444-4444-4444-8444-444444444444'
    await harness.harness.repos.bindings.create({ id: bindingId, deviceId, hostId: other.id })

    const crossHost = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${host.id}/bindings/${bindingId}`,
      headers: bearer(host.token),
    })
    expect(crossHost.statusCode).toBe(404)

    const own = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${other.id}/bindings/${bindingId}`,
      headers: bearer(other.token),
    })
    expect(own.statusCode).toBe(204)
    expect(await harness.harness.repos.bindings.listByHost(other.id)).toHaveLength(0)
    expect(await harness.harness.repos.audit.countByAction('binding.revoke')).toBe(1)
  })

  it('lets a phone unbind itself and 404s someone else binding', async () => {
    const deviceId = await seedDevice(harness.harness)
    const otherDevice = await seedDevice(harness.harness, 'Other')
    const host = await seedHost(harness.harness, 'token-a')
    const bindingId = '55555555-5555-4555-8555-555555555555'
    await harness.harness.repos.bindings.create({ id: bindingId, deviceId: otherDevice, hostId: host.id })
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const foreign = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/bindings/${bindingId}`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
    })
    expect(foreign.statusCode).toBe(404)

    const ownBinding = await harness.harness.repos.bindings.create({
      id: '66666666-6666-4666-8666-666666666666',
      deviceId,
      hostId: host.id,
    })
    const own = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/bindings/${ownBinding.id}`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
    })
    expect(own.statusCode).toBe(204)
  })
})

describe('host deletion', () => {
  it('deletes DNS, bindings and the token from the host side', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '77777777-7777-4777-8777-777777777777',
      deviceId,
      hostId: host.id,
    })
    const response = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${host.id}`,
      headers: bearer(host.token),
    })
    expect(response.statusCode).toBe(204)
    expect(harness.harness.dns.deleted).toEqual([host.fqdn])
    expect(await harness.harness.repos.bindings.listByHost(host.id)).toHaveLength(0)
    expect(await harness.harness.repos.audit.countByAction('host.delete')).toBe(1)

    const after = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/status`,
      headers: bearer(host.token),
    })
    expect(after.statusCode).toBe(404)
  })

  it('deletes from the phone side only when a binding exists', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const unbound = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${host.id}`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
    })
    expect(unbound.statusCode).toBe(404)

    await harness.harness.repos.bindings.create({
      id: '88888888-8888-4888-8888-888888888888',
      deviceId,
      hostId: host.id,
    })
    const bound = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${host.id}`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
    })
    expect(bound.statusCode).toBe(204)
  })

  it('404s a foreign host for the bearer path', async () => {
    const first = await seedHost(harness.harness, 'token-a')
    const second = await seedHost(harness.harness, 'token-b')
    const response = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/hosts/${second.id}`,
      headers: bearer(first.token),
    })
    expect(response.statusCode).toBe(404)
    expect(harness.harness.dns.deleted).toHaveLength(0)
  })
})
