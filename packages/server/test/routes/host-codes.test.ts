/**
 * Host-code flow tests — docs/CONTRACTS.md §2.2.
 *
 * The full device-authorization dance: the plugin asks for a code, the phone
 * looks it up and approves, the plugin polls and receives the token exactly once.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { sha256Hex } from '../../src/domain/index.js'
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

describe('host code creation', () => {
  it('issues a code, a secret and a verification URI', async () => {
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes',
      payload: { hostName: 'studio-mac', clientVersion: '0.1.0' },
    })
    expect(response.statusCode).toBe(200)
    const body = response.json()
    expect(body).toMatchObject({
      verificationUri: `https://api.example.com/bind?code=${body.hostCode as string}`,
      pollIntervalMs: 2000,
    })
    expect(body.codeId).toMatch(/^[0-9a-f-]{36}$/)
    expect(typeof body.hostSecret).toBe('string')
    // Only digests are stored.
    const row = await harness.harness.repos.hostCodes.findById(body.codeId as string)
    expect(row?.codeHash).toBe(sha256Hex(body.hostCode as string))
    expect(row?.hostSecretHash).toBe(sha256Hex(body.hostSecret as string))
    expect(JSON.stringify(row)).not.toContain(body.hostSecret as string)
  })

  it('rate limits the twenty-first request per hour', async () => {
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/v1/host-codes',
        payload: {},
      })
      expect(response.statusCode).toBe(200)
    }
    const limited = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes',
      payload: {},
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.headers['retry-after']).toBe('3600')
  })
})

describe('host code approval', () => {
  it('looks a code up, approves it and creates the host', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const created = (
      await harness.app.inject({ method: 'POST', url: '/v1/host-codes', payload: {} })
    ).json()

    const lookup = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes/lookup',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { hostCode: created.hostCode as string },
    })
    expect(lookup.statusCode).toBe(200)
    expect(lookup.json()).toMatchObject({
      codeId: created.codeId,
      status: 'pending',
      hostName: null,
      sourceIp: '127.0.0.1',
    })

    const approved = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${created.codeId as string}/approve`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(approved.statusCode).toBe(200)
    const body = approved.json()
    expect(body).toMatchObject({ subdomain: expect.stringMatching(/^[a-z2-9]{6}$/) })
    expect(body.fqdn).toBe(`${body.subdomain as string}.dsh.example.com`)

    const bindings = await harness.harness.repos.bindings.listByDevice(deviceId)
    expect(bindings).toHaveLength(1)
    expect(bindings[0]?.hostId).toBe(body.hostId)
    expect(await harness.harness.repos.audit.countByAction('host_code.approve')).toBe(1)
    expect(await harness.harness.repos.audit.countByAction('binding.create')).toBe(1)
  })

  it('denies a code and then refuses to approve it', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const created = (
      await harness.app.inject({ method: 'POST', url: '/v1/host-codes', payload: {} })
    ).json()

    const denied = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${created.codeId as string}/deny`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(denied.statusCode).toBe(204)

    const approve = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${created.codeId as string}/approve`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(approve.statusCode).toBe(409)
    expect(await harness.harness.repos.audit.countByAction('host_code.deny')).toBe(1)
  })

  it('404s an unknown code and 401s an unauthenticated approval', async () => {
    const unknown = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes/99999999-9999-4999-8999-999999999999/approve',
      payload: {},
    })
    expect(unknown.statusCode).toBe(401)

    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const missing = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes/99999999-9999-4999-8999-999999999999/approve',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(missing.statusCode).toBe(404)
  })
})

describe('token polling', () => {
  it('answers 202 while pending, then hands the token out exactly once', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const created = (
      await harness.app.inject({ method: 'POST', url: '/v1/host-codes', payload: {} })
    ).json()
    const codeId = created.codeId as string
    const hostSecret = created.hostSecret as string

    const pending = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${codeId}/token`,
      payload: { hostSecret },
    })
    expect(pending.statusCode).toBe(202)
    expect(pending.json()).toEqual({ status: 'pending' })

    await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${codeId}/approve`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })

    // The poll bucket allows one poll per two seconds.
    harness.harness.clock.advance(3_000)
    const claimed = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${codeId}/token`,
      payload: { hostSecret },
    })
    expect(claimed.statusCode).toBe(200)
    const body = claimed.json()
    expect(body).toMatchObject({ subdomain: expect.any(String), fqdn: expect.any(String) })
    expect(typeof body.deviceToken).toBe('string')
    expect(await harness.harness.repos.audit.countByAction('host.token_issue')).toBe(1)

    // A second claim is refused: the token was handed out once.
    harness.harness.clock.advance(3_000)
    const again = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${codeId}/token`,
      payload: { hostSecret },
    })
    expect(again.statusCode).toBe(403)
    expect(again.json().error.code).toBe('forbidden')
  })

  it('rate limits a poll burst with Retry-After: 2', async () => {
    const created = (
      await harness.app.inject({ method: 'POST', url: '/v1/host-codes', payload: {} })
    ).json()
    const first = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${created.codeId as string}/token`,
      payload: { hostSecret: created.hostSecret as string },
    })
    expect(first.statusCode).toBe(202)
    const second = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${created.codeId as string}/token`,
      payload: { hostSecret: created.hostSecret as string },
    })
    expect(second.statusCode).toBe(429)
    expect(second.headers['retry-after']).toBe('2')
  })

  it('rejects a wrong host secret with 403', async () => {
    const created = (
      await harness.app.inject({ method: 'POST', url: '/v1/host-codes', payload: {} })
    ).json()
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${created.codeId as string}/token`,
      payload: { hostSecret: 'not-the-secret' },
    })
    expect(response.statusCode).toBe(403)
  })

  it('answers 410 for an expired code', async () => {
    const codeId = '10101010-1010-4010-8010-101010101010'
    const hostSecret = 'expired-secret'
    await harness.harness.repos.hostCodes.create({
      id: codeId,
      codeHash: 'chain',
      hostSecretHash: sha256Hex(hostSecret),
      expiresAt: new Date(harness.harness.clock.now() - 1_000),
    })
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${codeId}/token`,
      payload: { hostSecret },
    })
    expect(response.statusCode).toBe(410)
    expect(response.json().error.code).toBe('expired')
  })
})

describe('adding another phone to a registered host', () => {
  it('creates a code without a secret and only adds a binding', async () => {
    const owner = await seedDevice(harness.harness, 'Owner')
    const second = await seedDevice(harness.harness, 'Second')
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.bindings.create({
      id: '20202020-2020-4020-8020-202020202020',
      deviceId: owner,
      hostId: host.id,
    })

    const created = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${host.id}/host-codes`,
      headers: bearer(host.token),
      payload: {},
    })
    expect(created.statusCode).toBe(200)
    const body = created.json()
    expect(body).not.toHaveProperty('hostSecret')
    expect(body.verificationUri).toContain(`/bind?code=${body.hostCode as string}`)

    const session = await seedSession(harness.harness, harness.config, second)
    const approved = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${body.codeId as string}/approve`,
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(approved.statusCode).toBe(200)
    expect(approved.json()).toEqual({
      hostId: host.id,
      subdomain: host.subdomain,
      fqdn: host.fqdn,
    })

    // The host keeps its token and gains a second binding.
    const row = await harness.harness.repos.hosts.findById(host.id)
    expect(row?.tokenHash).toBe(sha256Hex(host.token))
    expect(await harness.harness.repos.bindings.listByHost(host.id)).toHaveLength(2)
  })

  it('404s a foreign host for the add-device path', async () => {
    const first = await seedHost(harness.harness, 'token-a')
    const second = await seedHost(harness.harness, 'token-b')
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${second.id}/host-codes`,
      headers: bearer(first.token),
      payload: {},
    })
    expect(response.statusCode).toBe(404)
  })
})
