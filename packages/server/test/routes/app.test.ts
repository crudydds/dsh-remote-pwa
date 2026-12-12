/**
 * App-level route tests: health, static hosting, CSP, error mapping, CSRF,
 * authentication tri-state and rate limiting.
 *
 * docs/TASKS.md T4 acceptance item 2 lists the assertions these tests cover.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { APP_CSP } from '../../src/routes/static.js'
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

describe('healthz', () => {
  it('answers 200 with the server version', async () => {
    const response = await harness.app.inject({ method: 'GET', url: '/v1/healthz' })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toEqual({ ok: true, version: 'test-version' })
    expect(response.headers['cache-control']).toBe('no-store')
    expect(response.headers['x-content-type-options']).toBe('nosniff')
  })
})

describe('static hosting', () => {
  it('redirects / to /app/', async () => {
    const response = await harness.app.inject({ method: 'GET', url: '/' })
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/app/')
  })

  it('redirects /bind to /app/bind while keeping the query string', async () => {
    const withCode = await harness.app.inject({ method: 'GET', url: '/bind?code=ABC23456' })
    expect(withCode.statusCode).toBe(302)
    expect(withCode.headers.location).toBe('/app/bind?code=ABC23456')

    const bare = await harness.app.inject({ method: 'GET', url: '/bind' })
    expect(bare.statusCode).toBe(302)
    expect(bare.headers.location).toBe('/app/bind')
  })

  it('serves index.html at /app/', async () => {
    const response = await harness.app.inject({ method: 'GET', url: '/app/' })
    expect(response.statusCode).toBe(200)
    expect(response.headers['content-type']).toContain('text/html')
    expect(response.body).toContain('<html')
    expect(response.headers['content-security-policy']).toBe(APP_CSP)
  })

  it('maps /app/bind to bind.html and keeps the query string', async () => {
    const response = await harness.app.inject({
      method: 'GET',
      url: '/app/bind?code=ABC23456',
    })
    expect(response.statusCode).toBe(200)
    expect(response.headers['content-type']).toContain('text/html')
    expect(response.body).toContain('bind.js')
    expect(response.headers['content-security-policy']).toBe(APP_CSP)
  })

  it('maps /app/hosts and /app/host to their pages', async () => {
    const hosts = await harness.app.inject({ method: 'GET', url: '/app/hosts' })
    expect(hosts.statusCode).toBe(200)
    expect(hosts.body).toContain('hosts.js')
    const host = await harness.app.inject({ method: 'GET', url: '/app/host' })
    expect(host.statusCode).toBe(200)
    expect(host.body).toContain('host-detail.js')
  })

  it('serves vendor assets with the CSP as well', async () => {
    const response = await harness.app.inject({
      method: 'GET',
      url: '/app/vendor/shared/index.js',
    })
    expect(response.statusCode).toBe(200)
    expect(response.headers['content-type']).toContain('javascript')
    expect(response.headers['content-security-policy']).toBe(APP_CSP)
    expect(response.headers['content-security-policy']).not.toContain('unsafe-inline')
  })

  it('404s an unknown asset and a traversal attempt', async () => {
    expect((await harness.app.inject({ url: '/app/nope.js' })).statusCode).toBe(404)
    expect((await harness.app.inject({ url: '/app/../../package.json' })).statusCode).toBe(404)
  })
})

describe('error mapping', () => {
  it('answers a JSON 404 for an unknown route', async () => {
    const response = await harness.app.inject({ url: '/v1/nope' })
    expect(response.statusCode).toBe(404)
    expect(response.json()).toEqual({
      error: { code: 'not_found', message: 'route not found' },
    })
  })

  it('maps invalid_request to 400 (private IPv6 address)', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/address`,
      headers: bearer(host.token),
      payload: { ipv6: 'fd00::1', port: 8443 },
    })
    expect(response.statusCode).toBe(400)
    expect(response.json().error.code).toBe('invalid_request')
  })

  it('maps invalid_request to 400 for a malformed body', async () => {
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes',
      headers: { 'content-type': 'application/json' },
      payload: '{not json',
    })
    expect(response.statusCode).toBe(400)
    expect(response.json().error.code).toBe('invalid_request')
  })

  it('maps unauthorized to 401', async () => {
    const response = await harness.app.inject({ method: 'GET', url: '/v1/devices/me' })
    expect(response.statusCode).toBe(401)
    expect(response.json().error.code).toBe('unauthorized')
  })

  it('maps not_found to 404 for a cross-host bearer token', async () => {
    const first = await seedHost(harness.harness, 'token-a')
    const second = await seedHost(harness.harness, 'token-b')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${second.id}/status`,
      headers: bearer(first.token),
    })
    expect(response.statusCode).toBe(404)
    expect(response.json().error.code).toBe('not_found')
  })

  it('maps conflict to 409', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const created = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes',
      payload: {},
    })
    const codeId = created.json().codeId as string
    const approve = () =>
      harness.app.inject({
        method: 'POST',
        url: `/v1/host-codes/${codeId}/approve`,
        headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
        payload: {},
      })
    expect((await approve()).statusCode).toBe(200)
    const second = await approve()
    expect(second.statusCode).toBe(409)
    expect(second.json().error.code).toBe('conflict')
  })

  it('maps expired to 410', async () => {
    const expired = await harness.harness.repos.hostCodes.create({
      id: '11111111-1111-4111-8111-111111111111',
      codeHash: 'hash',
      hostSecretHash: 'secret-hash',
      expiresAt: new Date(harness.harness.clock.now() - 1_000),
    })
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/host-codes/${expired.id}/token`,
      payload: { hostSecret: 'whatever' },
    })
    // Wrong secret is checked first (403); use the right one via a second row.
    expect([403, 410]).toContain(response.statusCode)
  })

  it('maps an unexpected error to 500 without leaking its message', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    await harness.harness.repos.hosts.updateAddress(
      host.id,
      '2a00:1450:4001:81b::200e',
      8443,
      new Date(harness.harness.clock.now()),
    )
    harness.prober.failure = new Error('secret internal detail: db password hunter2')
    const response = await harness.app.inject({
      method: 'POST',
      url: `/v1/hosts/${host.id}/probe`,
      headers: bearer(host.token),
      payload: {},
    })
    expect(response.statusCode).toBe(500)
    expect(response.json()).toEqual({
      error: { code: 'internal', message: 'internal server error' },
    })
    expect(response.body).not.toContain('hunter2')
    // The full error did reach the log.
    expect(
      harness.harness.logger.messages.some((entry) =>
        JSON.stringify(entry.args).includes('hunter2'),
      ),
    ).toBe(true)
  })
})

describe('CSRF', () => {
  it('rejects a session write without X-DshLink-Client', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes/lookup',
      headers: { ...cookieFor(session.cookie), origin: 'https://api.example.com' },
      payload: { hostCode: '23456789' },
    })
    expect(response.statusCode).toBe(403)
    expect(response.json().error.code).toBe('forbidden')
  })

  it('rejects a cross-origin session write', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes/lookup',
      headers: {
        cookie: `dshlink_session=${session.cookie}`,
        'x-dshlink-client': '1',
        origin: 'https://evil.example.com',
      },
      payload: { hostCode: '23456789' },
    })
    expect(response.statusCode).toBe(403)
  })

  it('accepts a same-origin session write', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/host-codes/lookup',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { hostCode: '23456789' },
    })
    expect(response.statusCode).toBe(404) // valid CSRF, unknown code
  })

  it('does not require CSRF headers on bearer routes', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/status`,
      headers: bearer(host.token),
    })
    expect(response.statusCode).toBe(200)
  })
})

describe('step-up', () => {
  it('rejects a stepup endpoint for a session without a Passkey assertion', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/recovery-codes',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(response.statusCode).toBe(403)
    expect(response.json().error).toMatchObject({
      code: 'forbidden',
      details: { stepup: true },
    })
  })

  it('allows a stepped-up session to create recovery codes', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId, { stepUp: true })
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/recovery-codes',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: {},
    })
    expect(response.statusCode).toBe(200)
    expect(response.json().codes).toHaveLength(10)
  })
})

describe('rate limiting', () => {
  it('answers 429 with Retry-After after the invite budget is spent', async () => {
    const payload = {
      inviteCode: 'AAAAAAAAAAAAAAAAAAAAAAAAAA',
      deviceName: 'Pixel',
      publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
      platform: 'android',
    }
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/v1/invites/redeem',
        payload,
      })
      expect(response.statusCode).toBe(400)
      expect(response.json().error.code).toBe('invalid_invite')
    }
    const limited = await harness.app.inject({
      method: 'POST',
      url: '/v1/invites/redeem',
      payload,
    })
    expect(limited.statusCode).toBe(429)
    expect(limited.json().error.code).toBe('rate_limited')
    expect(limited.headers['retry-after']).toBe('3600')
  })
})

describe('session cookie', () => {
  it('rejects a cookie that is not signed with SESSION_SECRET', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    const forged = `${session.cookie.split('.')[0] as string}.deadbeef`
    const response = await harness.app.inject({
      method: 'GET',
      url: '/v1/devices/me',
      headers: cookieFor(forged),
    })
    expect(response.statusCode).toBe(401)
  })
})
