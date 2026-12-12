/**
 * Hosts domain: token scoping, IPv6 validation, address reporting, rate limits
 * and bindings. Contract §2.3 / §1 / §9.
 */

import { randomUUID } from 'node:crypto'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { sha256Hex } from '../src/domain/crypto.js'
import {
  assertHostScope,
  clearAcmeChallenge,
  deleteHost,
  recordProbe,
  reportHostAddress,
  resolveHostByToken,
  setAcmeChallenge,
  updateHostCertificate,
} from '../src/domain/hosts.js'
import { createBinding, revokeBinding } from '../src/domain/host-codes.js'
import { createTestContext, type TestContext } from './harness.js'

const GLOBAL_IPV6 = '2a00:1450:4001:81b::200e'

let seq = 0

/** Insert a device row directly. */
async function seedDevice(harness: TestContext): Promise<string> {
  const id = randomUUID()
  await harness.repos.devices.create({
    id,
    publicKeyJwk: { kty: 'EC', crv: 'P-256', x: `x-${id}`, y: `y-${id}` },
    name: 'Pixel',
    platform: 'android',
  })
  return id
}

/** Insert a live host whose device token is known to the test. */
async function seedHost(
  harness: TestContext,
  token = 'host-token',
): Promise<{ id: string; fqdn: string; token: string }> {
  seq += 1
  const subdomain = `host${seq}`
  const host = await harness.repos.hosts.create({
    id: randomUUID(),
    subdomain,
    fqdn: `${subdomain}.dsh.example.com`,
    tokenHash: sha256Hex(token),
  })
  return { id: host.id, fqdn: host.fqdn, token }
}

describe('hosts', () => {
  let harness: TestContext

  beforeEach(async () => {
    harness = await createTestContext()
  })

  afterEach(async () => {
    await harness.cleanup()
  })

  /* ---------------------------------------------------------------- */
  /* Token scoping                                                     */
  /* ---------------------------------------------------------------- */

  describe('device-token scope', () => {
    it('treats another host as not_found for every host-scoped operation', async () => {
      const first = await seedHost(harness, 'token-a')
      const second = await seedHost(harness, 'token-b')

      await expect(
        assertHostScope(harness.ctx, { token: first.token, hostId: second.id }),
      ).rejects.toMatchObject({ code: 'not_found' })

      const address = {
        hostId: second.id,
        token: first.token,
        ipv6: GLOBAL_IPV6,
        port: 8443,
      }
      await expect(reportHostAddress(harness.ctx, address)).rejects.toMatchObject({
        code: 'not_found',
      })
      await expect(
        setAcmeChallenge(harness.ctx, { hostId: second.id, token: first.token, values: ['v'] }),
      ).rejects.toMatchObject({ code: 'not_found' })
      await expect(
        clearAcmeChallenge(harness.ctx, { hostId: second.id, token: first.token }),
      ).rejects.toMatchObject({ code: 'not_found' })
      await expect(
        updateHostCertificate(harness.ctx, {
          hostId: second.id,
          token: first.token,
          notBefore: new Date(0),
          notAfter: new Date(1000),
        }),
      ).rejects.toMatchObject({ code: 'not_found' })
      await expect(
        recordProbe(harness.ctx, { hostId: second.id, token: first.token, result: { ok: true } }),
      ).rejects.toMatchObject({ code: 'not_found' })
      await expect(
        deleteHost(harness.ctx, { hostId: second.id, token: first.token }),
      ).rejects.toMatchObject({ code: 'not_found' })

      // The other host is untouched: no DNS write, no address, still live.
      expect(harness.dns.aaaa).toHaveLength(0)
      expect(harness.dns.deleted).toHaveLength(0)
      const row = await harness.repos.hosts.findById(second.id)
      expect(row).toMatchObject({ ipv6: null, port: null, fqdn: second.fqdn, deletedAt: null })
    })

    it('accepts the matching token', async () => {
      const host = await seedHost(harness, 'token-a')
      await expect(
        assertHostScope(harness.ctx, { token: host.token, hostId: host.id }),
      ).resolves.toBeUndefined()
    })
  })

  /* ---------------------------------------------------------------- */
  /* IPv6 validation                                                   */
  /* ---------------------------------------------------------------- */

  describe('address validation', () => {
    const rejected = [
      ['loopback', '::1'],
      ['ULA', 'fd00::1'],
      ['link-local', 'fe80::1'],
      ['IPv4-mapped', '::ffff:1.2.3.4'],
      ['unspecified', '::'],
      ['multicast', 'ff02::1'],
      ['documentation', '2001:db8::1'],
    ] as const

    it.each(rejected)('rejects a %s address', async (_label, ipv6) => {
      const host = await seedHost(harness)
      await expect(
        reportHostAddress(harness.ctx, { hostId: host.id, token: host.token, ipv6, port: 443 }),
      ).rejects.toMatchObject({ code: 'invalid_request' })

      const row = await harness.repos.hosts.findById(host.id)
      expect(row?.ipv6).toBeNull()
      expect(harness.dns.aaaa).toHaveLength(0)
    })

    it.each([
      ['2A00:1450:4001:081B:0000:0000:0000:200E', '2a00:1450:4001:81b::200e'],
      ['2606:4700:4700:0:0:0:0:1111', '2606:4700:4700::1111'],
      ['2a00:1450:4001:81b::200e', '2a00:1450:4001:81b::200e'],
    ])('accepts %s and stores the RFC 5952 form %s', async (input, expected) => {
      const host = await seedHost(harness)
      const result = await reportHostAddress(harness.ctx, {
        hostId: host.id,
        token: host.token,
        ipv6: input,
        port: 8443,
      })
      expect(result.changed).toBe(true)
      expect(result.fqdn).toBe(host.fqdn)

      const row = await harness.repos.hosts.findById(host.id)
      expect(row).toMatchObject({ ipv6: expected, port: 8443 })
      expect(harness.dns.aaaa).toEqual([{ fqdn: host.fqdn, ipv6: expected, ttl: 60 }])
    })

    it('rejects an out-of-range port', async () => {
      const host = await seedHost(harness)
      await expect(
        reportHostAddress(harness.ctx, {
          hostId: host.id,
          token: host.token,
          ipv6: GLOBAL_IPV6,
          port: 0,
        }),
      ).rejects.toMatchObject({ code: 'invalid_request' })
      await expect(
        reportHostAddress(harness.ctx, {
          hostId: host.id,
          token: host.token,
          ipv6: GLOBAL_IPV6,
          port: 65536,
        }),
      ).rejects.toMatchObject({ code: 'invalid_request' })
    })
  })

  /* ---------------------------------------------------------------- */
  /* Address reporting                                                 */
  /* ---------------------------------------------------------------- */

  describe('address reporting', () => {
    it('is idempotent for the same address and updates DNS only on change', async () => {
      const host = await seedHost(harness)

      const first = await reportHostAddress(harness.ctx, {
        hostId: host.id,
        token: host.token,
        ipv6: GLOBAL_IPV6,
        port: 8443,
      })
      expect(first).toMatchObject({ changed: true, ttl: 60, fqdn: host.fqdn })
      expect(harness.dns.aaaa).toHaveLength(1)
      const seenAfterFirst = (await harness.repos.hosts.findById(host.id))!.lastSeenAt

      harness.clock.advance(30 * 1000)
      const second = await reportHostAddress(harness.ctx, {
        hostId: host.id,
        token: host.token,
        ipv6: GLOBAL_IPV6.toUpperCase(),
        port: 8443,
      })
      expect(second.changed).toBe(false)
      // DNS was not written again, but last_seen_at moved forward.
      expect(harness.dns.aaaa).toHaveLength(1)
      const row = await harness.repos.hosts.findById(host.id)
      expect(row!.lastSeenAt).not.toBe(seenAfterFirst)
      expect(row!.lastSeenAt).toBe('2026-01-01T00:00:30.000Z')
      expect(await harness.repos.audit.countByAction('host.address_change')).toBe(1)

      // A changed address writes DNS again and is audited.
      const changed = await reportHostAddress(harness.ctx, {
        hostId: host.id,
        token: host.token,
        ipv6: '2606:4700:4700::1111',
        port: 8443,
      })
      expect(changed.changed).toBe(true)
      expect(harness.dns.aaaa).toHaveLength(2)
      // DNS write happens before the use case returns.
      expect(harness.dns.aaaa[1]).toEqual({
        fqdn: host.fqdn,
        ipv6: '2606:4700:4700::1111',
        ttl: 60,
      })
      expect(await harness.repos.audit.countByAction('host.address_change')).toBe(2)
      const audited = await harness.repos.audit.list({ action: 'host.address_change' })
      expect(audited[0]!.detail).toMatchObject({
        ipv6: '2606:4700:4700::1111',
        port: 8443,
        previousIpv6: GLOBAL_IPV6,
      })
    })

    it('rate limits the seventh report in a minute and recovers after the window', async () => {
      const host = await seedHost(harness)
      const report = (): Promise<unknown> =>
        reportHostAddress(harness.ctx, {
          hostId: host.id,
          token: host.token,
          ipv6: GLOBAL_IPV6,
          port: 8443,
        })

      for (let attempt = 1; attempt <= 6; attempt += 1) {
        await expect(report()).resolves.toBeDefined()
      }
      await expect(report()).rejects.toMatchObject({ code: 'rate_limited' })
      expect(await harness.limiter.remaining('host.address', host.id, 6, 60 * 1000)).toBe(0)

      // The sliding window has moved past every recorded event.
      harness.clock.advance(60 * 1000 + 1)
      await expect(report()).resolves.toBeDefined()
    })
  })

  /* ---------------------------------------------------------------- */
  /* Bindings                                                          */
  /* ---------------------------------------------------------------- */

  describe('bindings', () => {
    it('creates, lists and revokes bindings in both directions', async () => {
      const deviceId = await seedDevice(harness)
      const host = await seedHost(harness)

      const created = await createBinding(harness.ctx, { deviceId, hostId: host.id })
      expect(created.created).toBe(true)
      // Idempotent: the same pair returns the existing binding.
      const again = await createBinding(harness.ctx, { deviceId, hostId: host.id })
      expect(again).toMatchObject({ bindingId: created.bindingId, created: false })
      expect(await harness.repos.audit.countByAction('binding.create')).toBe(1)

      const byDevice = await harness.repos.bindings.listByDevice(deviceId)
      expect(byDevice).toHaveLength(1)
      expect(byDevice[0]).toMatchObject({ hostId: host.id, deviceName: 'Pixel', devicePlatform: 'android' })

      const byHost = await harness.repos.bindings.listByHost(host.id)
      expect(byHost).toHaveLength(1)
      expect(byHost[0]).toMatchObject({ deviceId, revokedAt: null })

      await revokeBinding(harness.ctx, { bindingId: created.bindingId })
      expect(await harness.repos.audit.countByAction('binding.revoke')).toBe(1)
      expect(await harness.repos.bindings.listByDevice(deviceId)).toHaveLength(0)
      expect(await harness.repos.bindings.listByHost(host.id)).toHaveLength(0)
      await expect(
        revokeBinding(harness.ctx, { bindingId: created.bindingId }),
      ).rejects.toMatchObject({ code: 'not_found' })

      // After a revoke the pair can be bound again.
      const rebound = await createBinding(harness.ctx, { deviceId, hostId: host.id })
      expect(rebound.created).toBe(true)
      expect(rebound.bindingId).not.toBe(created.bindingId)
    })

    it('rejects a duplicate (device, host) pair at the partial unique index', async () => {
      const deviceId = await seedDevice(harness)
      const host = await seedHost(harness)
      await harness.repos.bindings.create({ id: randomUUID(), deviceId, hostId: host.id })
      await expect(
        harness.repos.bindings.create({ id: randomUUID(), deviceId, hostId: host.id }),
      ).rejects.toThrow()
    })
  })

  /* ---------------------------------------------------------------- */
  /* Deletion / ACME                                                   */
  /* ---------------------------------------------------------------- */

  describe('host lifecycle', () => {
    it('deletes DNS, revokes bindings and the token', async () => {
      const deviceId = await seedDevice(harness)
      const host = await seedHost(harness)
      await createBinding(harness.ctx, { deviceId, hostId: host.id })

      await deleteHost(harness.ctx, { hostId: host.id, token: host.token })

      expect(harness.dns.deleted).toEqual([host.fqdn])
      expect(harness.dns.cleared).toEqual([host.fqdn])
      expect(await harness.repos.bindings.listByHost(host.id)).toHaveLength(0)
      await expect(
        resolveHostByToken(harness.ctx, { token: host.token }),
      ).rejects.toMatchObject({ code: 'not_found' })
      expect(await harness.repos.audit.countByAction('host.delete')).toBe(1)
    })

    it('writes and clears ACME TXT values', async () => {
      const host = await seedHost(harness)
      await setAcmeChallenge(harness.ctx, {
        hostId: host.id,
        token: host.token,
        values: ['one', 'two'],
      })
      expect(harness.dns.txt).toEqual([{ fqdn: host.fqdn, values: ['one', 'two'] }])
      expect(await harness.repos.acmeChallenges.listByHost(host.id)).toHaveLength(2)

      await clearAcmeChallenge(harness.ctx, { hostId: host.id, token: host.token })
      expect(harness.dns.cleared).toEqual([host.fqdn])
      expect(await harness.repos.acmeChallenges.listByHost(host.id)).toHaveLength(0)
    })
  })
})
