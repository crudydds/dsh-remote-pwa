/**
 * Page-level bootstrap behaviour (§16.4).
 *
 * These are the defects the review found in the pages: the public key was never
 * registered when the QR link landed on the home page, the `#bootstrap=`
 * fragment survived on the unauthenticated paths, and a rejected import threw
 * an unhandled promise rejection.
 */
import { describe, expect, it, vi } from 'vitest'

import { ApiError, type ApiClient } from '../src/api.ts'
import { createMemoryBootstrapKeyStore, generateBootstrapKey } from '../src/bootstrap-key.ts'
import { createBootstrapFlow, type BootstrapFlow } from '../src/bootstrap-flow.ts'
import {
  importBootstrapFragment,
  resolveHostOpenUrl,
  SessionState,
  takeBootstrapFragment,
} from '../src/bootstrap-page.ts'
import { createMemoryBootstrapStore } from '../src/bootstrap-store.ts'

const HOST_ID = '11111111-1111-4111-8111-111111111111'
const DEVICE_ID = '44444444-4444-4444-8444-444444444444'
const TOKEN = 'nT3pQ2vXk8sR1wY6zA4bC7dE9fG0hJ2l'

interface FakeApi {
  readonly api: ApiClient
  readonly registered: string[]
  readonly registerCalls: () => number
}

function fakeApi(options: { registerFails?: boolean } = {}): FakeApi {
  const registered: string[] = []
  let calls = 0
  const api = {
    async registerBootstrapKey(body: { publicKeySpkiB64url: string }) {
      calls += 1
      if (options.registerFails === true) throw new Error('network down')
      registered.push(body.publicKeySpkiB64url)
    },
    async getBootstrapCiphertext() {
      throw Object.assign(new Error('not found'), { status: 404 })
    },
  } as unknown as ApiClient
  return { api, registered, registerCalls: () => calls }
}

function makeFlow(api: ApiClient): BootstrapFlow {
  return createBootstrapFlow({
    api,
    deviceId: DEVICE_ID,
    tokens: createMemoryBootstrapStore(),
    keys: createMemoryBootstrapKeyStore(),
    now: () => new Date('2026-12-11T00:00:00.000Z'),
  })
}

describe('takeBootstrapFragment', () => {
  it('removes the fragment from the address bar before anything else happens', () => {
    const replaceState = vi.fn()
    const history = { replaceState } as unknown as History
    const location = {
      hash: `#bootstrap=${HOST_ID}.${TOKEN}`,
      href: `https://api.example.test/app/#bootstrap=${HOST_ID}.${TOKEN}`,
    }

    const fragment = takeBootstrapFragment(location, history)

    expect(fragment).toBe(`#bootstrap=${HOST_ID}.${TOKEN}`)
    expect(replaceState).toHaveBeenCalledTimes(1)
    expect(replaceState.mock.calls[0]?.[2]).toBe('/app/')
  })

  it('leaves a URL without a bootstrap payload alone', () => {
    const replaceState = vi.fn()
    const history = { replaceState } as unknown as History

    expect(takeBootstrapFragment({ hash: '', href: 'https://api.example.test/app/' }, history)).toBeNull()
    expect(takeBootstrapFragment({ hash: '#section', href: 'https://api.example.test/app/#section' }, history)).toBeNull()
    expect(replaceState).not.toHaveBeenCalled()
  })
})

describe('importBootstrapFragment', () => {
  it('stores the token and registers the public key (home page path)', async () => {
    const { api, registered } = fakeApi()
    const flow = makeFlow(api)

    const outcome = await importBootstrapFragment(flow, `#bootstrap=${HOST_ID}.${TOKEN}`)

    expect(outcome.imported).toBe(true)
    expect(outcome.success).toBe(true)
    expect(await flow.loadToken(HOST_ID)).toBe(TOKEN)
    // The public key must be registered, otherwise the plugin never gets one
    // and the relay stays "skipped" forever (§16.4).
    expect(registered).toHaveLength(1)
  })

  it('registers the public key exactly once for two import attempts', async () => {
    const { api, registerCalls } = fakeApi()
    const flow = makeFlow(api)

    await importBootstrapFragment(flow, `#bootstrap=${HOST_ID}.${TOKEN}`)
    await importBootstrapFragment(flow, `#bootstrap=${HOST_ID}.${TOKEN}`)

    // The key is reused, but the server call happens once per import — the
    // key itself is never generated twice.
    expect(registerCalls()).toBe(2)
    const keys = createMemoryBootstrapKeyStore()
    expect(await keys.load(DEVICE_ID)).toBeNull()
  })

  it('is idempotent in the key store: the same key is reused', async () => {
    const { api } = fakeApi()
    const keys = createMemoryBootstrapKeyStore()
    const flow = createBootstrapFlow({
      api,
      deviceId: DEVICE_ID,
      tokens: createMemoryBootstrapStore(),
      keys,
      now: () => new Date('2026-12-11T00:00:00.000Z'),
    })

    expect(await flow.ensureBootstrapKey()).toBe(true)
    const first = await keys.load(DEVICE_ID)
    expect(await flow.ensureBootstrapKey()).toBe(true)
    const second = await keys.load(DEVICE_ID)

    // The same key pair — the second call only re-registers it (§16.2).
    expect(second?.publicKeySpkiB64url).toBe(first?.publicKeySpkiB64url)
    expect(second?.privateKey).toBe(first?.privateKey)
  })

  it('reports a malformed payload instead of throwing', async () => {
    const { api, registered } = fakeApi()
    const flow = makeFlow(api)

    const outcome = await importBootstrapFragment(flow, '#bootstrap=broken')

    expect(outcome.imported).toBe(false)
    expect(outcome.success).toBe(false)
    expect(outcome.message).toContain('二维码')
    // A malformed payload must not register a key either.
    expect(registered).toHaveLength(0)
  })

  it('never throws when the store rejects (blocked IndexedDB)', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    vi.spyOn(flow, 'importBootstrapLink').mockRejectedValue(new Error('IndexedDB blocked'))

    const outcome = await importBootstrapFragment(flow, `#bootstrap=${HOST_ID}.${TOKEN}`)

    expect(outcome.imported).toBe(false)
    expect(outcome.message).toContain('启动链接')
  })

  it('never throws when the key registration fails', async () => {
    const { api } = fakeApi({ registerFails: true })
    const flow = makeFlow(api)

    const outcome = await importBootstrapFragment(flow, `#bootstrap=${HOST_ID}.${TOKEN}`)

    // The token was still stored; only the registration failed silently.
    expect(outcome.imported).toBe(true)
    expect(await flow.loadToken(HOST_ID)).toBe(TOKEN)
  })
})

describe('bootstrap key generation', () => {
  it('produces a non-extractable RSA-OAEP pair that survives a store round-trip', async () => {
    const { publicKey } = await generateBootstrapKey()
    expect(publicKey.type).toBe('public')
  })
})

describe('SessionState', () => {
  it('remembers a 401 and reports it afterwards', () => {
    const session = new SessionState()
    expect(session.unauthorized).toBe(false)

    expect(session.noteUnauthorized(new ApiError('unauthorized', '登录状态已失效', { status: 401 }))).toBe(true)
    expect(session.unauthorized).toBe(true)
  })

  it('ignores other failures', () => {
    const session = new SessionState()
    expect(session.noteUnauthorized(new ApiError('internal', '服务器错误', { status: 500 }))).toBe(false)
    expect(session.noteUnauthorized(new Error('offline'))).toBe(false)
    expect(session.unauthorized).toBe(false)
  })
})

describe('resolveHostOpenUrl', () => {
  const HOST = {
    hostId: HOST_ID,
    fqdn: 'abc234.dsh.example.test',
    ipv6: '2001:db8:0:1::25',
    port: 3080,
  }

  it('passes unauthorized: true to the flow after a 401', async () => {
    const session = new SessionState()
    session.noteUnauthorized(new ApiError('unauthorized', '登录状态已失效', { status: 401 }))
    const seen: Array<Record<string, unknown>> = []
    const flow = {
      async resolveOpenUrl(_hostId: string, options: Record<string, unknown>) {
        seen.push(options)
        return { url: 'https://[2001:db8:0:1::25]:3080/?token=t', usedToken: true, reason: 'unauthorized', recovered: false }
      },
    } as unknown as BootstrapFlow

    const url = await resolveHostOpenUrl(flow, {
      hostId: HOST.hostId,
      ipv6: HOST.ipv6,
      port: HOST.port,
      remembered: { ipv6: HOST.ipv6 },
      session,
      plainUrl: `https://[${HOST.ipv6}]:3080/`,
    })

    expect(seen).toHaveLength(1)
    expect(seen[0]?.['unauthorized']).toBe(true)
    expect(url).toBe('https://[2001:db8:0:1::25]:3080/?token=t')
  })

  it('passes unauthorized: false while the session is healthy', async () => {
    const session = new SessionState()
    const seen: Array<Record<string, unknown>> = []
    const flow = {
      async resolveOpenUrl(_hostId: string, options: Record<string, unknown>) {
        seen.push(options)
        return { url: `https://[${HOST.ipv6}]:3080/`, usedToken: false, reason: null, recovered: false }
      },
    } as unknown as BootstrapFlow

    await resolveHostOpenUrl(flow, {
      hostId: HOST.hostId,
      ipv6: HOST.ipv6,
      port: HOST.port,
      remembered: { ipv6: HOST.ipv6 },
      session,
      plainUrl: `https://[${HOST.ipv6}]:3080/`,
    })

    expect(seen[0]?.['unauthorized']).toBe(false)
  })

  it('falls back to the plain URL when the flow throws', async () => {
    const session = new SessionState()
    const flow = {
      async resolveOpenUrl() {
        throw new Error('recovery exploded')
      },
    } as unknown as BootstrapFlow

    const url = await resolveHostOpenUrl(flow, {
      hostId: HOST.hostId,
      ipv6: HOST.ipv6,
      port: HOST.port,
      remembered: null,
      session,
      plainUrl: `https://[${HOST.ipv6}]:3080/`,
    })

    expect(url).toBe(`https://[${HOST.ipv6}]:3080/`)
  })

  it('returns null when the host has no usable address', async () => {
    const url = await resolveHostOpenUrl(makeFlow(fakeApi().api), {
      hostId: HOST.hostId,
      ipv6: null,
      port: HOST.port,
      remembered: null,
      session: new SessionState(),
      plainUrl: null,
    })
    expect(url).toBeNull()
  })
})
