import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { LaunchTokenSource, tokenFromEntryUrls, tokenFromUrl } from '../../src/dsh/bootstrap-token.js'
import { createStateStore } from '../../src/dsh/state-store.js'
import { BootstrapReporter } from '../../src/core/bootstrap.js'
import { FakeLogger, FakeRegistrationClient } from '../core/fakes.js'

/**
 * §16.3 token capture: memory only, both sources, no disk write and no token in any
 * log line. The fake context mirrors the real Cordis event bus (collecting event,
 * listeners run in registration order) closely enough to exercise the fallback order.
 */

const EVENT = 'webserver/entry-url'

class FakeEventContext {
  /** Lazy services, exactly like `ctx.get()`. */
  readonly services: Record<string, unknown> = {}
  readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>()

  get(key: string): unknown {
    return this.services[key]
  }

  on(name: string, listener: (...args: unknown[]) => void): () => void {
    const list = this.listeners.get(name) ?? []
    list.push(listener)
    this.listeners.set(name, list)
    return () => {
      const current = this.listeners.get(name) ?? []
      const index = current.indexOf(listener)
      if (index >= 0) current.splice(index, 1)
    }
  }

  emit(_target: unknown, name: string, ...args: unknown[]): void {
    for (const listener of [...(this.listeners.get(name) ?? [])]) listener(...args)
  }

  /** Fire the event as `dsh-web-app` does. */
  dispatch(name: string, ...args: unknown[]): void {
    this.emit(undefined, name, ...args)
  }
}

const TOKEN = 'A'.repeat(43)
const TOKEN_URL = `https://[::1]:3080/?token=${TOKEN}`

afterEach(() => {
  delete (globalThis as { navigator?: unknown }).navigator
})

describe('token helpers', () => {
  it('reads only the token query parameter, verbatim and opaquely', () => {
    expect(tokenFromUrl('https://[::1]:3080/?token=abc')).toBe('abc')
    expect(tokenFromUrl('https://[::1]:3080/?x=1&token=abc&y=2')).toBe('abc')
    expect(tokenFromUrl('https://[::1]:3080/')).toBeNull()
    expect(tokenFromUrl('https://[::1]:3080/?token=')).toBeNull()
    expect(tokenFromUrl('not a url')).toBeNull()
    expect(tokenFromUrl(undefined)).toBeNull()
  })

  it('finds the token among entry URLs and ignores the rest', () => {
    expect(
      tokenFromEntryUrls([
        { label: 'dsh web', url: 'https://[::1]:3080/' },
        { label: 'dsh web', url: TOKEN_URL },
      ]),
    ).toBe(TOKEN)
    expect(tokenFromEntryUrls([{ label: 'dsh web', url: 'https://[::1]:3080/' }])).toBeNull()
    expect(tokenFromEntryUrls(undefined)).toBeNull()
  })
})

describe('webserver/entry-url capture (§16.3 source 1)', () => {
  it('holds the token in memory and fires one change callback', async () => {
    const ctx = new FakeEventContext()
    ctx.services.webServer = { getOrigin: () => 'https://[::1]:3080' }
    // The token provider appends its entry during dispatch, like DSH's provider.
    ctx.on(EVENT, (_baseUrl, entries) => {
      ;(entries as unknown[]).push({ label: 'dsh web', url: TOKEN_URL, open: true })
    })
    const logger = new FakeLogger()
    const changes: string[] = []
    const source = new LaunchTokenSource({ ctx, logger, onTokenChange: (t) => changes.push(t) })

    expect(source.start()).toBe(true)
    ctx.dispatch(EVENT, 'https://[::1]:3080', [])
    await Promise.resolve()

    expect(source.token).toBe(TOKEN)
    expect(changes).toEqual([TOKEN])
  })

  it('treats a URL without a token as "no token": no error, no callback', async () => {
    const ctx = new FakeEventContext()
    ctx.on(EVENT, (_baseUrl, entries) => {
      ;(entries as unknown[]).push({ label: 'dsh web', url: 'https://[::1]:3080/', open: true })
    })
    const changes: string[] = []
    const source = new LaunchTokenSource({
      ctx,
      logger: new FakeLogger(),
      onTokenChange: (t) => changes.push(t),
    })

    source.start()
    ctx.dispatch(EVENT, 'https://[::1]:3080', [])
    await Promise.resolve()
    await source.refresh()

    expect(source.token).toBeNull()
    expect(changes).toEqual([])
  })

  it('pulls the token by emitting the event itself (refresh path)', async () => {
    const ctx = new FakeEventContext()
    ctx.services.webServer = { getOrigin: () => 'https://[::1]:3080' }
    ctx.services.webApp = { getAdvertisedUrl: () => 'https://[::1]:3080' }
    ctx.on(EVENT, (baseUrl, entries) => {
      ;(entries as unknown[]).push({ label: 'dsh web', url: `${String(baseUrl)}/?token=${TOKEN}`, open: true })
    })
    const source = new LaunchTokenSource({ ctx, logger: new FakeLogger() })

    // No `start()`: the pull path alone must capture the token.
    expect(source.start()).toBe(true)
    await expect(source.refresh()).resolves.toBe(TOKEN)
    expect(source.token).toBe(TOKEN)
  })
})

describe('remoteConnection.loginUrl() fallback (§16.3 source 2)', () => {
  it('captures the token when the event is unavailable', async () => {
    const ctx = new FakeEventContext()
    // A composition without the event API at all: no `on`, no `emit`.
    const eventless = {
      get: (key: string) => (key === 'remoteConnection' ? { loginUrl: () => TOKEN_URL } : undefined),
    }
    const source = new LaunchTokenSource({ ctx: eventless, logger: new FakeLogger() })

    expect(source.start()).toBe(false)
    await expect(source.refresh()).resolves.toBe(TOKEN)
    expect(source.token).toBe(TOKEN)
    expect(ctx.listeners.size).toBe(0)
  })

  it('treats a throwing loginUrl() as "no token yet" and scrubs the log', async () => {
    const logger = new FakeLogger()
    const eventless = {
      get: (key: string) =>
        key === 'remoteConnection'
          ? {
              loginUrl: async () => {
                throw new Error(`token login disabled for ${TOKEN_URL}`)
              },
            }
          : undefined,
    }
    const source = new LaunchTokenSource({ ctx: eventless, logger })

    await expect(source.refresh()).resolves.toBeNull()
    expect(source.token).toBeNull()
    for (const entry of logger.entries) {
      expect(entry.message).not.toContain(TOKEN)
    }
  })
})

describe('memory-only guarantee (§16.3)', () => {
  it('writes nothing to the state directory and never logs the token', async () => {
    const root = await mkdtemp(join(tmpdir(), 'dsh-link-bootstrap-'))
    try {
      const store = createStateStore(root)
      await store.ensureRoot()
      await store.writeHostToken('device-token')

      const before = (await readdir(root, { recursive: true })).sort()

      const logger = new FakeLogger()
      const ctx = new FakeEventContext()
      ctx.services.webServer = { getOrigin: () => 'https://[::1]:3080' }
      ctx.on(EVENT, (_baseUrl, entries) => {
        ;(entries as unknown[]).push({ label: 'dsh web', url: TOKEN_URL, open: true })
      })
      const source = new LaunchTokenSource({ ctx, logger, onTokenChange: () => undefined })
      source.start()
      ctx.dispatch(EVENT, 'https://[::1]:3080', [])
      await Promise.resolve()

      const registration = new FakeRegistrationClient()
      registration.bootstrapDeviceKeys = [
        {
          deviceId: '9f1c1f2e-6f3a-4b6d-9a55-2f5c8e1d7a10',
          // A well-formed SPKI is irrelevant here: the fake never touches crypto.
          publicKeySpkiB64url: 'bm90LWEtcmVhbC1rZXk='.repeat(8),
        },
      ]
      const reporter = new BootstrapReporter({
        registration,
        logger,
        encrypt: () => 'Y2lwaGVydGV4dA==',
      })
      await reporter.report('host-1', source.token!)

      expect(source.token).toBe(TOKEN)
      const after = (await readdir(root, { recursive: true })).sort()
      // Nothing was created, renamed or deleted by the capture/relay path.
      expect(after).toEqual(before)

      for (const entry of await readdir(root, { recursive: true, withFileTypes: true })) {
        if (!entry.isFile()) continue
        const content = await readFile(join(entry.parentPath, entry.name), 'utf8')
        expect(content).not.toContain(TOKEN)
      }
      for (const entry of logger.entries) {
        expect(entry.message).not.toContain(TOKEN)
      }
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })
})
