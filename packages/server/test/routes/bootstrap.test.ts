/**
 * §16 bootstrap relay route tests — docs/CONTRACTS.md §16.2.
 *
 * Three credentials, three rules: the phone writes its public key with a session
 * (+ CSRF, since it is a session write), the plugin lists keys and replaces the
 * batch with the host token, and the phone reads back its own ciphertext with a
 * session plus a binding.
 */

import { randomUUID } from 'node:crypto'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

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

/** A §16 public key placeholder, long enough for the 64..2048 schema. */
function publicKey(tag: string): string {
  return `${tag}-${'k'.repeat(256)}`
}

/** A §16 ciphertext placeholder (an RSA-OAEP 2048 output is 256 bytes). */
function ciphertext(tag: string): string {
  return `${tag}-${'c'.repeat(256)}`
}

interface BootstrapKeysBody {
  keys: { deviceId: string; publicKeySpkiB64url: string }[]
}

let harness: RouteTestContext

beforeEach(async () => {
  harness = await createRouteTestContext()
})

afterEach(async () => {
  await harness.cleanup()
})

/** Bind a seeded device to a host and return the binding id. */
async function bind(hostId: string, deviceId: string): Promise<string> {
  const binding = await harness.harness.repos.bindings.create({ id: randomUUID(), deviceId, hostId })
  return binding.id
}

/** Call `GET /v1/hosts/{id}/bootstrap-keys` with the host token. */
async function keysOf(host: { id: string; token: string }): Promise<BootstrapKeysBody> {
  const response = await harness.app.inject({
    method: 'GET',
    url: `/v1/hosts/${host.id}/bootstrap-keys`,
    headers: bearer(host.token),
  })
  expect(response.statusCode).toBe(200)
  return response.json() as BootstrapKeysBody
}

describe('POST /v1/devices/me/bootstrap-key', () => {
  it('overwrites the public key and reads back the newest one', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const first = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { publicKeySpkiB64url: publicKey('first') },
    })
    expect(first.statusCode).toBe(204)

    const second = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { publicKeySpkiB64url: publicKey('second') },
    })
    expect(second.statusCode).toBe(204)

    expect(await harness.harness.repos.devices.findBootstrapPublicKey(deviceId)).toBe(
      publicKey('second'),
    )
    expect((await harness.harness.repos.devices.findById(deviceId))?.bootstrapPublicKey).toBe(
      publicKey('second'),
    )
    // Log discipline (§16.2): the key material never reaches the log.
    expect(JSON.stringify(harness.harness.logger.messages)).not.toContain(publicKey('second'))
  })

  it('rejects a session write without an Origin header', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      headers: { cookie: `dshlink_session=${session.cookie}`, 'x-dshlink-client': '1' },
      payload: { publicKeySpkiB64url: publicKey('no-origin') },
    })
    expect(response.statusCode).toBe(403)
    expect(response.json().error.code).toBe('forbidden')
    // Rejected before the write: the key never lands.
    expect(await harness.harness.repos.devices.findBootstrapPublicKey(deviceId)).toBeNull()
  })

  it('rejects a cross-origin session write', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      headers: {
        cookie: `dshlink_session=${session.cookie}`,
        'x-dshlink-client': '1',
        origin: 'https://evil.example.com',
      },
      payload: { publicKeySpkiB64url: publicKey('cross-origin') },
    })
    expect(response.statusCode).toBe(403)
    expect(response.json().error.code).toBe('forbidden')
    expect(await harness.harness.repos.devices.findBootstrapPublicKey(deviceId)).toBeNull()
  })

  it('rejects a session write without the CSRF client header', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      headers: { ...cookieFor(session.cookie), origin: 'https://api.example.com' },
      payload: { publicKeySpkiB64url: publicKey('no-client-header') },
    })
    expect(response.statusCode).toBe(403)
    expect(response.json().error.code).toBe('forbidden')
  })

  it('requires a session cookie', async () => {
    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      payload: { publicKeySpkiB64url: publicKey('anonymous') },
    })
    expect(response.statusCode).toBe(401)
  })

  it('rejects a too-short public key as invalid_request', async () => {
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'POST',
      url: '/v1/devices/me/bootstrap-key',
      headers: { ...csrfHeaders(), ...cookieFor(session.cookie) },
      payload: { publicKeySpkiB64url: 'too-short' },
    })
    expect(response.statusCode).toBe(400)
    expect(response.json().error.code).toBe('invalid_request')
  })
})

describe('GET /v1/hosts/:id/bootstrap-keys', () => {
  it('lists only bound, unrevoked devices that registered a key', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const otherHost = await seedHost(harness.harness, 'token-b')
    const withKey = await seedDevice(harness.harness, 'Pixel')
    const withoutKey = await seedDevice(harness.harness, 'Tablet')
    const unbound = await seedDevice(harness.harness, 'Laptop')
    const otherHostDevice = await seedDevice(harness.harness, 'Desktop')

    await bind(host.id, withKey)
    await bind(host.id, withoutKey)
    await bind(otherHost.id, otherHostDevice)
    // `unbound` intentionally registers a key but has no binding.
    for (const id of [withKey, unbound, otherHostDevice]) {
      await harness.harness.repos.devices.setBootstrapPublicKey(id, publicKey(id.slice(0, 8)))
    }

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap-keys`,
      headers: bearer(host.token),
    })
    expect(response.statusCode).toBe(200)
    expect(response.json()).toEqual({
      keys: [{ deviceId: withKey, publicKeySpkiB64url: publicKey(withKey.slice(0, 8)) }],
    })
  })

  it('drops a device once its binding is revoked', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const deviceId = await seedDevice(harness.harness)
    const bindingId = await bind(host.id, deviceId)
    await harness.harness.repos.devices.setBootstrapPublicKey(deviceId, publicKey('revoked'))

    expect((await keysOf(host)).keys).toHaveLength(1)
    await harness.harness.repos.bindings.revoke(bindingId, new Date(harness.harness.clock.now()))
    expect((await keysOf(host)).keys).toEqual([])
  })

  it('orders keys by deviceId so a plugin batch is stable', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const first = await seedDevice(harness.harness, 'Pixel')
    const second = await seedDevice(harness.harness, 'Tablet')
    await bind(host.id, first)
    await bind(host.id, second)
    await harness.harness.repos.devices.setBootstrapPublicKey(first, publicKey('a'))
    await harness.harness.repos.devices.setBootstrapPublicKey(second, publicKey('b'))

    const body = await keysOf(host)
    expect(body.keys.map((key) => key.deviceId)).toEqual([first, second].sort())
  })
})

describe('PUT /v1/hosts/:id/bootstrap', () => {
  it('replaces the whole batch: 2 rows, then 1, then empty', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const first = await seedDevice(harness.harness, 'Pixel')
    const second = await seedDevice(harness.harness, 'Tablet')
    await bind(host.id, first)
    await bind(host.id, second)

    const two = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: bearer(host.token),
      payload: {
        items: [
          { deviceId: first, ciphertextB64url: ciphertext('one') },
          { deviceId: second, ciphertextB64url: ciphertext('two') },
        ],
      },
    })
    expect(two.statusCode).toBe(204)
    expect(
      (await harness.harness.repos.bootstrap.findForDevice(second, host.id))?.ciphertextB64url,
    ).toBe(ciphertext('two'))
    // Log discipline: the ciphertext never reaches the log.
    expect(JSON.stringify(harness.harness.logger.messages)).not.toContain(ciphertext('two'))

    const one = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: bearer(host.token),
      payload: { items: [{ deviceId: first, ciphertextB64url: ciphertext('three') }] },
    })
    expect(one.statusCode).toBe(204)
    expect(
      (await harness.harness.repos.bootstrap.findForDevice(first, host.id))?.ciphertextB64url,
    ).toBe(ciphertext('three'))
    expect(await harness.harness.repos.bootstrap.findForDevice(second, host.id)).toBeNull()

    // An empty batch clears the host.
    const cleared = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: bearer(host.token),
      payload: { items: [] },
    })
    expect(cleared.statusCode).toBe(204)
    expect(await harness.harness.repos.bootstrap.findForDevice(first, host.id)).toBeNull()
  })

  it('rejects the whole batch when an item is not bound, leaving stored rows untouched', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const bound = await seedDevice(harness.harness, 'Pixel')
    const stranger = await seedDevice(harness.harness, 'Stranger')
    await bind(host.id, bound)

    const accepted = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: bearer(host.token),
      payload: { items: [{ deviceId: bound, ciphertextB64url: ciphertext('original') }] },
    })
    expect(accepted.statusCode).toBe(204)

    const rejected = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: bearer(host.token),
      payload: {
        items: [
          { deviceId: bound, ciphertextB64url: ciphertext('overwritten') },
          { deviceId: stranger, ciphertextB64url: ciphertext('stranger') },
        ],
      },
    })
    expect(rejected.statusCode).toBe(400)
    expect(rejected.json().error.code).toBe('invalid_request')

    expect(
      (await harness.harness.repos.bootstrap.findForDevice(bound, host.id))?.ciphertextB64url,
    ).toBe(ciphertext('original'))
    expect(await harness.harness.repos.bootstrap.findForDevice(stranger, host.id)).toBeNull()
  })

  it('rejects duplicated deviceIds in one batch', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const deviceId = await seedDevice(harness.harness)
    await bind(host.id, deviceId)

    const response = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: bearer(host.token),
      payload: {
        items: [
          { deviceId, ciphertextB64url: ciphertext('one') },
          { deviceId, ciphertextB64url: ciphertext('two') },
        ],
      },
    })
    expect(response.statusCode).toBe(400)
    expect(response.json().error.code).toBe('invalid_request')
    expect(await harness.harness.repos.bootstrap.findForDevice(deviceId, host.id)).toBeNull()
  })
})

describe('GET /v1/hosts/:id/bootstrap', () => {
  it('returns this device ciphertext and updatedAt', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const deviceId = await seedDevice(harness.harness, 'Pixel')
    const otherDevice = await seedDevice(harness.harness, 'Tablet')
    await bind(host.id, deviceId)
    await bind(host.id, otherDevice)
    await harness.harness.repos.bootstrap.replaceForHost(host.id, [
      { deviceId, ciphertextB64url: ciphertext('for-phone') },
      { deviceId: otherDevice, ciphertextB64url: ciphertext('for-tablet') },
    ])
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(200)
    const body = response.json() as { ciphertextB64url: string; updatedAt: string }
    expect(body.ciphertextB64url).toBe(ciphertext('for-phone'))
    expect(Object.keys(body).sort()).toEqual(['ciphertextB64url', 'updatedAt'])
    expect(Number.isFinite(Date.parse(body.updatedAt))).toBe(true)
  })

  it('answers 404 when the device is not bound to the host', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const deviceId = await seedDevice(harness.harness)
    const session = await seedSession(harness.harness, harness.config, deviceId)
    await harness.harness.repos.bootstrap.replaceForHost(host.id, [
      { deviceId, ciphertextB64url: ciphertext('unbound') },
    ])

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(404)
    expect(response.json().error.code).toBe('not_found')
  })

  it('answers 404 when the device is bound but has no ciphertext', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const deviceId = await seedDevice(harness.harness)
    await bind(host.id, deviceId)
    const session = await seedSession(harness.harness, harness.config, deviceId)

    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap`,
      headers: cookieFor(session.cookie),
    })
    expect(response.statusCode).toBe(404)
  })

  it('requires a session cookie', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap`,
    })
    expect(response.statusCode).toBe(401)
  })
})

describe('plugin authentication', () => {
  it('answers 401 without a bearer token', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const keys = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap-keys`,
    })
    expect(keys.statusCode).toBe(401)

    const put = await harness.app.inject({
      method: 'PUT',
      url: `/v1/hosts/${host.id}/bootstrap`,
      payload: { items: [] },
    })
    expect(put.statusCode).toBe(401)
  })

  it('answers 401 for a malformed authorization header', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap-keys`,
      headers: { authorization: 'Basic abc' },
    })
    expect(response.statusCode).toBe(401)
  })

  it('answers 404 for another host token (cross-host is always 404, §2.3)', async () => {
    const first = await seedHost(harness.harness, 'token-a')
    const second = await seedHost(harness.harness, 'token-b')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${first.id}/bootstrap-keys`,
      headers: bearer(second.token),
    })
    expect(response.statusCode).toBe(404)
  })

  it('answers 404 for an unknown bearer token', async () => {
    const host = await seedHost(harness.harness, 'token-a')
    const response = await harness.app.inject({
      method: 'GET',
      url: `/v1/hosts/${host.id}/bootstrap-keys`,
      headers: bearer('not-a-real-token'),
    })
    expect(response.statusCode).toBe(404)
  })
})
