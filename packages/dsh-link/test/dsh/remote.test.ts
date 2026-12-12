import { describe, expect, it } from 'vitest'
import type { Logger } from '@dsh-link/shared'
import { ROUTES, RemoteRouter, RemoteRouteError, type RemoteBridge } from '../../src/dsh/remote.js'
import type { FetchRouteLike } from '../../src/dsh/context.js'

/**
 * Route registration, self-healing and error mapping (§13.2/§13.3) without a DSH
 * process: the fake connection records routes exactly like the real registry
 * (a duplicate path throws, the disposer removes it).
 *
 * The owner gate itself lives in DSH (`dsh-client-connection/src/rpc-host.ts:157`)
 * and cannot be exercised here — the fake has one principal. What the router owns
 * is the handler-side half: the request fence and the `{confirm:true}` gate, both
 * asserted below.
 */

class QuietLogger implements Logger {
  readonly lines: string[] = []
  debug(message: string): void { this.lines.push(`debug ${message}`) }
  info(message: string): void { this.lines.push(`info ${message}`) }
  warn(message: string): void { this.lines.push(`warn ${message}`) }
  error(message: string): void { this.lines.push(`error ${message}`) }
}

class FakeConnection {
  readonly routes = new Map<string, FetchRouteLike>()
  readonly registerCalls: string[] = []
  readonly disposeCalls: string[] = []

  readonly fetch = {
    register: (route: FetchRouteLike): (() => Promise<void>) => {
      if (this.routes.has(route.path)) throw new Error(`connection: exact Fetch route "${route.path}" is already registered`)
      this.routes.set(route.path, route)
      this.registerCalls.push(route.path)
      return async () => {
        this.routes.delete(route.path)
        this.disposeCalls.push(route.path)
      }
    },
  }
}

function bridge(overrides: Partial<RemoteBridge> = {}): RemoteBridge {
  return {
    status: async () => ({ state: 'ready' }),
    bind: async () => ({ state: 'awaiting_approval' }),
    unbind: async () => ({ state: 'unbound' }),
    revokeAllDevices: async () => ({ state: 'unbound' }),
    probe: async () => ({ status: 'reachable', checkedAt: '2026-01-01T00:00:00.000Z', source: 'prober' }),
    ...overrides,
  }
}

function routerWith(options: { connection?: unknown } = {}) {
  const logger = new QuietLogger()
  const services: Record<string, unknown> = { connection: 'connection' in options ? options.connection : new FakeConnection() }
  const ctx = { get: (key: string) => services[key], logger }
  const router = new RemoteRouter({ ctx, bridge: bridge(), logger })
  return { router, services, logger }
}

interface CallInit {
  readonly body?: string
  readonly headers?: Record<string, string>
}

/**
 * Dispatch one request through a registered route the way a browser would: JSON
 * content type plus a Host header, which the node carrier always supplies
 * (`dsh-client-connection/src/http-bridge.ts`, `req.headers`).
 */
async function call(
  connection: FakeConnection,
  path: string,
  init: CallInit = {},
): Promise<{ status: number; body: Record<string, unknown>; text: string }> {
  const route = connection.routes.get(path)
  if (route === undefined) throw new Error(`route ${path} is not registered`)
  const response = await route.fetch(
    new Request(`http://localhost${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', host: 'localhost', ...init.headers },
      body: init.body ?? '{}',
    }),
  )
  const text = await response.text()
  return { status: response.status, body: JSON.parse(text) as Record<string, unknown>, text }
}

describe('RemoteRouter registration', () => {
  it('registers exactly the five POST routes of §13.2', async () => {
    const { router, services } = routerWith()
    await expect(router.refresh()).resolves.toBe(true)
    const connection = services.connection as FakeConnection
    expect([...connection.routes.keys()].sort()).toEqual(Object.values(ROUTES).sort())
    for (const route of connection.routes.values()) {
      expect(route.methods).toEqual(['POST'])
      expect(route.requestBody).toBe('buffered')
    }
    expect(router.registered).toBe(true)
  })

  it('answers { ok, action, data, at } with status 200', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const { status, body } = await call(services.connection as FakeConnection, ROUTES.status)
    expect(status).toBe(200)
    expect(body).toMatchObject({ ok: true, action: 'status', data: { state: 'ready' } })
    expect(typeof body.at).toBe('string')
  })

  it('maps a RemoteRouteError onto its status and fixed code text', async () => {
    const connection = new FakeConnection()
    const services: Record<string, unknown> = { connection }
    const logger = new QuietLogger()
    const router = new RemoteRouter({
      ctx: { get: (key: string) => services[key], logger },
      logger,
      bridge: bridge({
        probe: async () => {
          throw new RemoteRouteError(409, 'not_bound', 'dsh-link: the host is not bound yet')
        },
      }),
    })
    await router.refresh()
    const { status, body } = await call(connection, ROUTES.probe)
    expect(status).toBe(409)
    expect(body).toMatchObject({ ok: false, error: { code: 'not_bound', message: 'the host is not bound yet' } })
  })

  it('answers a fixed message for an unexpected throw and keeps the detail in the log', async () => {
    const connection = new FakeConnection()
    const logger = new QuietLogger()
    const secret = 'B'.repeat(43)
    const router = new RemoteRouter({
      ctx: { get: (key: string) => (key === 'connection' ? connection : undefined), logger },
      logger,
      bridge: bridge({
        bind: async () => {
          throw new TypeError(`boom while calling https://svc.test/bind?token=${secret}`)
        },
      }),
    })
    await router.refresh()
    const { status, body, text } = await call(connection, ROUTES.bind)
    expect(status).toBe(500)
    expect(body.error).toEqual({ code: 'internal', message: 'the host failed to complete the action' })
    // No stack, no exception text, no token in the wire format…
    expect(text).not.toContain('boom')
    expect(text).not.toContain(secret)
    // …while the log keeps a scrubbed detail line for the operator.
    const warn = logger.lines.find((line) => line.startsWith('warn dsh-link: remote bind failed'))
    expect(warn).toBeDefined()
    expect(warn).toContain('boom')
    expect(warn).not.toContain(secret)
    expect(warn).toContain('[redacted]')
  })
})

describe('RemoteRouter request fence (§13.2)', () => {
  it('refuses a non-JSON content type with 403 (simple-form CSRF shape)', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const { status, body } = await call(services.connection as FakeConnection, ROUTES.bind, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'x=1',
    })
    expect(status).toBe(403)
    expect(body).toMatchObject({ ok: false, action: 'bind', error: { code: 'forbidden' } })
  })

  it('refuses a request with no content type at all', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const route = (services.connection as FakeConnection).routes.get(ROUTES.status)!
    const response = await route.fetch(
      new Request(`http://localhost${ROUTES.status}`, { method: 'POST', headers: { host: 'localhost' }, body: '{}' }),
    )
    expect(response.status).toBe(403)
  })

  it('refuses Sec-Fetch-Site: cross-site even with a JSON body', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const { status } = await call(services.connection as FakeConnection, ROUTES.bind, {
      headers: { 'sec-fetch-site': 'cross-site' },
    })
    expect(status).toBe(403)
  })

  it('refuses an Origin that is not the request Host', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const connection = services.connection as FakeConnection
    expect((await call(connection, ROUTES.bind, { headers: { origin: 'https://evil.test' } })).status).toBe(403)
    expect((await call(connection, ROUTES.bind, { headers: { origin: 'null' } })).status).toBe(403)
  })

  it('admits a same-origin Origin and an origin-less curl request', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const connection = services.connection as FakeConnection
    const sameOrigin = await call(connection, ROUTES.bind, { headers: { origin: 'http://localhost' } })
    expect(sameOrigin.status).toBe(200)
    expect(sameOrigin.body).toMatchObject({ ok: true, action: 'bind' })
    expect((await call(connection, ROUTES.status)).status).toBe(200)
  })

  it('refuses an Origin when the request carries no Host to compare against', async () => {
    const connection = new FakeConnection()
    const logger = new QuietLogger()
    const router = new RemoteRouter({
      ctx: { get: () => connection, logger },
      logger,
      bridge: bridge(),
    })
    await router.refresh()
    const route = connection.routes.get(ROUTES.status)!
    const response = await route.fetch(
      new Request(`http://localhost${ROUTES.status}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'http://localhost' },
        body: '{}',
      }),
    )
    expect(response.status).toBe(403)
  })
})

describe('RemoteRouter confirmation gate (§13.2/§13.4)', () => {
  it('refuses revokeAllDevices without { confirm: true } and never reaches the bridge', async () => {
    let revocations = 0
    const connection = new FakeConnection()
    const logger = new QuietLogger()
    const router = new RemoteRouter({
      ctx: { get: () => connection, logger },
      logger,
      bridge: bridge({
        revokeAllDevices: async () => {
          revocations += 1
          return { state: 'unbound' }
        },
      }),
    })
    await router.refresh()
    const missing = await call(connection, ROUTES.revokeAllDevices)
    expect(missing.status).toBe(400)
    expect(missing.body).toMatchObject({ ok: false, error: { code: 'confirm_required' } })
    const falsy = await call(connection, ROUTES.revokeAllDevices, { body: '{"confirm":false}' })
    expect(falsy.status).toBe(400)
    expect(revocations).toBe(0)
  })

  it('refuses a body that is not JSON with 400 invalid_body', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const { status, body } = await call(services.connection as FakeConnection, ROUTES.revokeAllDevices, {
      body: 'not json',
    })
    expect(status).toBe(400)
    expect(body).toMatchObject({ ok: false, error: { code: 'invalid_body' } })
  })

  it('runs revokeAllDevices when the body confirms', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const { status, body } = await call(services.connection as FakeConnection, ROUTES.revokeAllDevices, {
      body: '{"confirm":true}',
    })
    expect(status).toBe(200)
    expect(body).toMatchObject({ ok: true, action: 'revokeAllDevices' })
  })

  it('does not demand a confirmation body from the other four actions', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const connection = services.connection as FakeConnection
    for (const path of [ROUTES.status, ROUTES.bind, ROUTES.unbind, ROUTES.probe]) {
      expect((await call(connection, path)).status).toBe(200)
    }
  })
})

describe('RemoteRouter self-healing (§13.3)', () => {
  it('tears down and rebuilds on every refresh', async () => {
    const { router, services } = routerWith()
    const connection = services.connection as FakeConnection
    await router.refresh()
    await router.refresh()
    expect(connection.disposeCalls).toHaveLength(5)
    expect(connection.routes.size).toBe(5)
    expect(router.revision).toBe(2)
  })

  it('re-registers on a new Connection instance after a row reload', async () => {
    const { router, services } = routerWith()
    const first = services.connection as FakeConnection
    await router.refresh()
    const second = new FakeConnection()
    services.connection = second
    await router.refresh()
    expect(first.routes.size).toBe(0)
    expect(second.routes.size).toBe(5)
  })

  it('stays idle (and retries later) while the connection service is absent', async () => {
    const { router, services } = routerWith({ connection: undefined })
    await expect(router.refresh()).resolves.toBe(false)
    expect(router.registered).toBe(false)
    services.connection = new FakeConnection()
    await expect(router.refresh()).resolves.toBe(true)
  })

  it('serializes concurrent refreshes', async () => {
    const { router, services } = routerWith()
    await Promise.all([router.refresh(), router.refresh(), router.refresh()])
    const connection = services.connection as FakeConnection
    expect(connection.routes.size).toBe(5)
    expect(router.revision).toBe(3)
  })

  it('removes every route on dispose', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    await router.dispose()
    expect((services.connection as FakeConnection).routes.size).toBe(0)
    expect(router.registered).toBe(false)
  })
})

describe('RemoteRouter disposal race (§13.3)', () => {
  it('never registers a route for a refresh requested after dispose', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const connection = services.connection as FakeConnection
    await router.dispose()
    const registeredBefore = connection.registerCalls.length
    const revisionBefore = router.revision

    await expect(router.refresh()).resolves.toBe(false)

    expect(connection.registerCalls).toHaveLength(registeredBefore)
    expect(router.revision).toBe(revisionBefore)
    expect(router.registered).toBe(false)
    expect(connection.routes.size).toBe(0)
    expect(router.disposed).toBe(true)
  })

  it('leaves no route behind when dispose lands on an in-flight refresh', async () => {
    const { router, services } = routerWith()
    const connection = services.connection as FakeConnection
    const inFlight = router.refresh()
    const disposal = router.dispose()
    const [mounted] = await Promise.all([inFlight, disposal])
    expect(mounted).toBe(false)
    expect(connection.routes.size).toBe(0)
    expect(router.registered).toBe(false)
    expect(router.revision).toBe(0)
  })

  it('is idempotent and cannot be revived by a later watchdog tick', async () => {
    const { router, services } = routerWith()
    await router.refresh()
    const connection = services.connection as FakeConnection
    await router.dispose()
    await router.dispose()
    expect(connection.routes.size).toBe(0)
    await expect(router.refresh()).resolves.toBe(false)
    expect(connection.disposeCalls).toHaveLength(5)
  })
})
