/**
 * Identity, phone-side and admin route tests — docs/CONTRACTS.md §2.1, §2.4, §2.5.
 *
 * WebAuthn ceremonies cannot be completed without an authenticator, so the
 * successful attestation/assertion paths are covered by T8's e2e run; here the
 * options endpoints, the challenge bookkeeping they must persist, and every
 * failure path are asserted.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { findApiRoute } from '@dsh-link/shared'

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

let harness: RouteTestContext

beforeEach(async () => {
  harness = await createRouteTestContext()
})

afterEach(async () => {
  await harness.cleanup()
})

describe('device challenge', () => {
  it('issues a challenge bound to the device', async () => {
    const deviceId = await seedDevice(harness.harness)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/challenge',
      payload: { deviceId },
    })
    expect(response.statusCode).toBe(200)
    const challenge = response.json().challenge as string
    expect(typeof challenge).toBe('string')
    const rows = await harness.harness.raw<{ device_id: string }>(
      'SELECT device_id FROM challenges WHERE challenge = $1',
      [challenge],
    )
    expect(rows).toEqual([{ device_id: deviceId }])
  })

  it('404s an unknown device and 400s a malformed body', async () => {
    const unknown = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/challenge',
      payload: { deviceId: '11111111-1111-4111-8111-111111111111' },
    })
    expect(unknown.statusCode).toBe(404)

    const malformed = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/challenge',
      payload: { deviceId: 'not-a-uuid' },
    })
    expect(malformed.statusCode).toBe(400)
  })
})

describe('challenge rate limit', () => {
  // docs/CONTRACTS.md §1 and §14.6: `/v1/auth/device` and `/v1/auth/passkey/*`
  // are `none` endpoints that share one 60/h/IP challenge bucket. Every attempt
  // fails cheap (401/404/409) but still consumes budget, so spending 60 units is
  // enough to reach the 429. `createRouteTestContext` builds a fresh
  // `MemoryRateLimiter`, so each test starts with an empty bucket.
  const unknownDeviceId = '11111111-1111-4111-8111-111111111111'

  it('429s the 61st POST /v1/auth/device with Retry-After', async () => {
    const payload = { deviceId: unknownDeviceId, challenge: 'challenge-1', signature: 'sig' }
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/v1/auth/device',
        payload,
      })
      expect(response.statusCode).not.toBe(429)
    }
    const limited = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/device',
      payload,
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.json().error.code).toBe('rate_limited')
    expect(limited.headers['retry-after']).toBe('3600')
  })

  it('429s the 61st POST /v1/auth/passkey/options with Retry-After', async () => {
    const payload = { deviceId: unknownDeviceId }
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/options',
        payload,
      })
      expect(response.statusCode).not.toBe(429)
    }
    const limited = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/passkey/options',
      payload,
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.json().error.code).toBe('rate_limited')
    expect(limited.headers['retry-after']).toBe('3600')
  })

  it('429s the 61st POST /v1/auth/passkey/verify with Retry-After', async () => {
    const payload = {
      deviceId: unknownDeviceId,
      challenge: 'challenge-1',
      assertion: {
        id: 'cred-1',
        rawId: 'cred-1',
        type: 'public-key' as const,
        response: { clientDataJSON: 'e30', authenticatorData: 'AAAA', signature: 'AAAA' },
      },
    }
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/verify',
        payload,
      })
      expect(response.statusCode).not.toBe(429)
    }
    const limited = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/passkey/verify',
      payload,
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.json().error.code).toBe('rate_limited')
    expect(limited.headers['retry-after']).toBe('3600')
  })

  it('shares one budget across the three challenge endpoints', async () => {
    // 30 + 30 whole requests spend the bucket; the next call on the third path
    // is limited, proving the three routes draw from the same 60/h/IP budget.
    for (let attempt = 0; attempt < 30; attempt += 1) {
      const device = await harness.app.inject({
        method: 'POST',
        url: '/v1/auth/device',
        payload: { deviceId: unknownDeviceId, challenge: 'challenge-1', signature: 'sig' },
      })
      expect(device.statusCode).not.toBe(429)
      const options = await harness.app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/options',
        payload: { deviceId: unknownDeviceId },
      })
      expect(options.statusCode).not.toBe(429)
    }
    const limited = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/passkey/verify',
      payload: {
        deviceId: unknownDeviceId,
        challenge: 'challenge-1',
        assertion: {
          id: 'cred-1',
          rawId: 'cred-1',
          type: 'public-key' as const,
          response: { clientDataJSON: 'e30', authenticatorData: 'AAAA', signature: 'AAAA' },
        },
      },
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.headers['retry-after']).toBe('3600')
  })
})

describe('passkey options', () => {
  it('returns creation options in an envelope and remembers the challenge', async () => {
    const route = findApiRoute('auth.passkey.options')
    expect(route).toBeDefined()

    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/passkeys/options',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(response.statusCode).toBe(200)
    const options = response.json()
    expect(options).toMatchObject({ challenge: expect.any(String) })

    // The challenge row exists so the registration can consume it (§12.6 gap).
    const consumed = await harness.harness.repos.challenges.consume(
      options.challenge as string,
      new Date(harness.harness.clock.now()),
    )
    expect(consumed?.deviceId).toBe(deviceId)
  })

  it('returns request options for a device that has a Passkey', async () => {
    const deviceId = await seedDevice(harness.harness)
    await harness.harness.repos.passkeys.create({
      id: '14141414-1414-4414-8414-141414141414',
      deviceId,
      credentialId: 'cred-1',
      publicKey: new Uint8Array([1, 2, 3, 4]),
      counter: 0,
      transports: [],
    })
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/passkey/options',
      payload: { deviceId },
    })
    expect(response.statusCode).toBe(200)
    const body = response.json()
    expect(body).toMatchObject({ passkeyOptions: { challenge: expect.any(String) } })
    const rows = await harness.harness.raw<{ device_id: string }>(
      'SELECT device_id FROM challenges WHERE challenge = $1',
      [body.passkeyOptions.challenge as string],
    )
    expect(rows).toEqual([{ device_id: deviceId }])
  })

  it('conflicts when the device has no Passkey yet (request options)', async () => {
    const deviceId = await seedDevice(harness.harness)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/passkey/options',
      payload: { deviceId },
    })
    expect(response.statusCode).toBe(409)
    expect(response.json().error.code).toBe('conflict')
  })
})

describe('device self-service', () => {
  it('returns the device summary', async () => {
    const deviceId = await seedDevice(harness.harness, 'Pixel 8', 'android')
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'GET',
      url: '/v1/devices/me',
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toEqual({
      deviceId,
      name: 'Pixel 8',
      platform: 'android',
      passkeys: 0,
      hasRecoveryCodes: false,
    })
  })

  it('lists bound hosts with bindingId and the probe state', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    const bindingId = '12121212-1212-4212-8212-121212121212'
    await harness.harness.repos.bindings.create({ id: bindingId, deviceId, hostId: host.id })
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: '/v1/devices/me/hosts',
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(200)
    expect(response.json().hosts).toEqual([
      {
        hostId: host.id,
        fqdn: host.fqdn,
        ipv6: null,
        port: null,
        hasCa: false,
        online: false,
        lastSeenAt: null,
        certNotAfter: null,
        probe: null,
        bindingId,
      },
    ])
  })

  it('exposes ipv6 and hasCa so the phone can dial and install the CA (§15.2)', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    const bindingId = '13131313-1313-4313-8313-131313131313'
    await harness.harness.repos.bindings.create({ id: bindingId, deviceId, hostId: host.id })
    await harness.harness.repos.hosts.updateAddress(
      host.id,
      '2a00:1450:4001:81b::200e',
      8443,
      new Date(harness.harness.clock.now()),
    )
    await harness.harness.repos.hosts.updateCertificate(
      host.id,
      new Date('2026-01-01T00:00:00.000Z'),
      new Date('2026-04-01T00:00:00.000Z'),
      '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
    )
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: '/v1/devices/me/hosts',
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(200)
    expect(response.json().hosts).toEqual([
      expect.objectContaining({
        hostId: host.id,
        ipv6: '2a00:1450:4001:81b::200e',
        port: 8443,
        hasCa: true,
        online: true,
        certNotAfter: '2026-04-01T00:00:00.000Z',
      }),
    ])
  })

  it('revokes the device with a stepped-up session and clears the cookie', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId, { stepUp: true })
    const response = await harness.app.inject({
      method: 'DELETE',
      url: '/v1/devices/me',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
    })
    expect(response.statusCode).toBe(204)
    const setCookie = String(response.headers['set-cookie'])
    expect(setCookie).toContain('dshlink_session=')
    expect(setCookie).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/)
    expect(await harness.harness.repos.audit.countByAction('device.revoke')).toBe(1)

    // The (now revoked) session no longer authenticates.
    const after = await harness.app.inject({
      method: 'GET',
      url: '/v1/devices/me',
      headers: cookieFor(session.cookie),
    })
    expect(after.statusCode).toBe(401)
  })
})

describe('recovery', () => {
  it('rotates the device key with a recovery code and revokes sessions', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId, { stepUp: true })
    const codes = (
      await harness.app.inject({
        method: 'POST',
        url: '/v1/devices/me/recovery-codes',
        headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
        payload: {},
      })
    ).json().codes as string[]

    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/recover',
      payload: {
        recoveryCode: codes[0] as string,
        deviceName: 'Pixel 8',
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'new-x', y: 'new-y' },
        platform: 'ios',
      },
    })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toMatchObject({ deviceId, challenge: expect.any(String) })
    const sessions = await harness.harness.raw<{ count: number }>(
      'SELECT count(*)::int AS count FROM sessions WHERE device_id = $1',
      [deviceId],
    )
    expect(sessions[0]?.count).toBe(0)
    expect(await harness.harness.repos.audit.countByAction('device.recover')).toBe(1)

    // The recovery code is single use.
    const again = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/recover',
      payload: {
        recoveryCode: codes[0] as string,
        deviceName: 'Pixel 8',
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'new-x', y: 'new-y' },
        platform: 'ios',
      },
    })
    expect(again.statusCode).toBe(401)
  })

  it('401s a bogus recovery code', async () => {
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/auth/recover',
      payload: {
        recoveryCode: 'nope',
        deviceName: 'Pixel',
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
        platform: 'ios',
      },
    })
    expect(response.statusCode).toBe(401)
    expect(response.json().error.code).toBe('unauthorized')
  })
})

describe('admin', () => {
  it('creates, lists and revokes invites', async () => {
    const created = await harness.app.inject({
      method: 'POST',
      url: '/v1/admin/invites',
      headers: bearer(harness.config.adminToken),
      payload: { label: 'friend', expiresInHours: 24 },
    })
    expect(created.statusCode).toBe(200)
    const invite = created.json()
    expect(invite.inviteCode).toMatch(/^[A-Z0-9]{5}(-[A-Z0-9]{5}){3}-[A-Z0-9]{6}$/)
    expect(invite.inviteCode).not.toMatch(/[01IU]/)

    const list = await harness.app.inject({
      method: 'GET',
      url: '/v1/admin/invites',
      headers: bearer(harness.config.adminToken),
    })
    expect(list.statusCode).toBe(200)
    expect(list.json().invites).toEqual([
      expect.objectContaining({
        inviteId: invite.inviteId,
        label: 'friend',
        status: 'active',
        usedAt: null,
        usedByDevice: null,
      }),
    ])

    const revoke = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/admin/invites/${invite.inviteId as string}`,
      headers: bearer(harness.config.adminToken),
    })
    expect(revoke.statusCode).toBe(204)

    const afterRevoke = await harness.app.inject({
      method: 'GET',
      url: '/v1/admin/invites',
      headers: bearer(harness.config.adminToken),
    })
    expect(afterRevoke.json().invites[0]).toMatchObject({ status: 'revoked' })
  })

  it('marks a redeemed invite as used and refuses to revoke it', async () => {
    const invite = (
      await harness.app.inject({
        method: 'POST',
        url: '/v1/admin/invites',
        headers: bearer(harness.config.adminToken),
        payload: {},
      })
    ).json()

    const redeem = await harness.app.inject({
      method: 'POST',
      url: '/v1/invites/redeem',
      payload: {
        inviteCode: invite.inviteCode as string,
        deviceName: 'Pixel',
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
        platform: 'android',
      },
    })
    expect(redeem.statusCode).toBe(200)
    expect(redeem.json()).toMatchObject({ challenge: expect.any(String) })
    expect(await harness.harness.repos.audit.countByAction('invite.redeem')).toBe(1)

    const list = await harness.app.inject({
      method: 'GET',
      url: '/v1/admin/invites',
      headers: bearer(harness.config.adminToken),
    })
    expect(list.json().invites[0]).toMatchObject({ status: 'used' })

    const revoke = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/admin/invites/${invite.inviteId as string}`,
      headers: bearer(harness.config.adminToken),
    })
    expect(revoke.statusCode).toBe(409)
  })

  it('lists hosts and deletes one (DNS, bindings, token)', async () => {
    const deviceId = await seedDevice(harness.harness)
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '13131313-1313-4313-8313-131313131313',
      deviceId,
      hostId: host.id,
    })

    const list = await harness.app.inject({
      method: 'GET',
      url: '/v1/admin/hosts',
      headers: bearer(harness.config.adminToken),
    })
    expect(list.statusCode).toBe(200)
    expect(list.json().hosts).toEqual([
      expect.objectContaining({ hostId: host.id, bindings: 1, probe: null }),
    ])

    const removed = await harness.app.inject({
      method: 'DELETE',
      url: `/v1/admin/hosts/${host.id}`,
      headers: bearer(harness.config.adminToken),
    })
    expect(removed.statusCode).toBe(204)
    expect(harness.harness.dns.deleted).toEqual([host.fqdn])
    expect(await harness.harness.repos.bindings.listByHost(host.id)).toHaveLength(0)
    expect(await harness.harness.repos.audit.countByAction('host.delete')).toBe(1)
  })

  it('401s a wrong or missing admin token', async () => {
    const wrong = await harness.app.inject({
      method: 'GET',
      url: '/v1/admin/invites',
      headers: bearer('wrong-token-0123456789'),
    })
    expect(wrong.statusCode).toBe(401)
    const missing = await harness.app.inject({ method: 'GET', url: '/v1/admin/invites' })
    expect(missing.statusCode).toBe(401)
  })
})
