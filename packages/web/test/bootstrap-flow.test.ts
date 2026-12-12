import { createPublicKey, publicEncrypt, constants as cryptoConstants, webcrypto } from 'node:crypto'
import { describe, expect, it, vi } from 'vitest'

import type { ApiClient } from '../src/api.ts'
import {
  createMemoryBootstrapKeyStore,
  exportBootstrapPublicKey,
  generateBootstrapKey,
} from '../src/bootstrap-key.ts'
import { createBootstrapFlow, type BootstrapFlowOptions } from '../src/bootstrap-flow.ts'
import { createMemoryBootstrapStore } from '../src/bootstrap-store.ts'
import { base64UrlToBytes, bytesToBase64Url } from '../src/base64url.ts'

const subtle: SubtleCrypto = webcrypto.subtle as unknown as SubtleCrypto

/** The plugin side of the relay (§16.3): Node `crypto.publicEncrypt`, OAEP/SHA-256. */
function publicEncryptOaep(spkiB64url: string, plaintext: string): Uint8Array {
  const key = createPublicKey({
    key: base64UrlToBytes(spkiB64url),
    format: 'der',
    type: 'spki',
  })
  return publicEncrypt(
    {
      key,
      oaepHash: 'sha256',
      padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING,
    },
    new TextEncoder().encode(plaintext),
  )
}

const HOST_ID = '11111111-1111-4111-8111-111111111111'
const DEVICE_ID = '44444444-4444-4444-8444-444444444444'
const IPV6 = '2001:db8:0:1::25'
const NEW_IPV6 = '2001:db8:0:1::26'
const TOKEN = 'nT3pQ2vXk8sR1wY6zA4bC7dE9fG0hJ2l'

interface FakeApiOptions {
  readonly ciphertext?: string | null
  readonly registerFails?: boolean
}

function fakeApi(options: FakeApiOptions = {}): {
  api: ApiClient
  registered: string[]
} {
  const registered: string[] = []
  const api = {
    async registerBootstrapKey(body: { publicKeySpkiB64url: string }) {
      if (options.registerFails === true) throw new Error('network down')
      registered.push(body.publicKeySpkiB64url)
    },
    async getBootstrapCiphertext() {
      if (options.ciphertext === undefined || options.ciphertext === null) {
        throw Object.assign(new Error('not found'), { status: 404 })
      }
      return {
        ciphertextB64url: options.ciphertext,
        updatedAt: '2026-12-11T00:00:00.000Z',
      }
    },
  } as unknown as ApiClient
  return { api, registered }
}

async function makeKeyPair(): Promise<{
  privateKey: CryptoKey
  publicKeySpkiB64url: string
}> {
  const { privateKey, publicKey } = await generateBootstrapKey(subtle)
  return { privateKey, publicKeySpkiB64url: await exportBootstrapPublicKey(publicKey, subtle) }
}

function makeFlow(
  api: ApiClient,
  overrides: Partial<BootstrapFlowOptions> = {},
): ReturnType<typeof createBootstrapFlow> {
  return createBootstrapFlow({
    api,
    deviceId: DEVICE_ID,
    tokens: createMemoryBootstrapStore(),
    keys: createMemoryBootstrapKeyStore(),
    now: () => new Date('2026-12-11T00:00:00.000Z'),
    ...overrides,
  })
}

describe('bootstrap flow — token import', () => {
  it('stores the token of a scanned link and can load it again', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)

    const result = await flow.importBootstrapLink(`#bootstrap=${HOST_ID}.${TOKEN}`)
    expect(result.ok).toBe(true)
    expect(await flow.loadToken(HOST_ID)).toBe(TOKEN)
  })

  it('reports a parse failure without storing anything', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)

    const result = await flow.importBootstrapLink('#bootstrap=broken')
    expect(result.ok).toBe(false)
    expect(await flow.loadToken(HOST_ID)).toBeNull()
  })

  it('clears a stored token', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    await flow.storeToken(HOST_ID, TOKEN)
    await flow.clearToken(HOST_ID)
    expect(await flow.loadToken(HOST_ID)).toBeNull()
  })
})

describe('bootstrap flow — key registration', () => {
  it('generates a key once and registers its public key', async () => {
    const { api, registered } = fakeApi()
    const flow = makeFlow(api)

    expect(await flow.ensureBootstrapKey()).toBe(true)
    expect(registered).toHaveLength(1)
    expect(registered[0]).toMatch(/^[A-Za-z0-9_-]+$/)

    // Idempotent: the second call reuses the key and registers the same
    // public key again (the server overwrites it).
    expect(await flow.ensureBootstrapKey()).toBe(true)
    expect(registered).toHaveLength(2)
    expect(registered[1]).toBe(registered[0])
  })

  it('does not throw when the registration fails', async () => {
    const { api } = fakeApi({ registerFails: true })
    const flow = makeFlow(api)
    await expect(flow.ensureBootstrapKey()).resolves.toBe(false)
  })
})

describe('bootstrap flow — automatic recovery', () => {
  it('opens the plain URL when the address did not change', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    await flow.storeToken(HOST_ID, TOKEN)

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })

    expect(result.url).toBe(`https://[${IPV6}]:3080/`)
    expect(result.usedToken).toBe(false)
    expect(result.reason).toBeNull()
  })

  it('opens with ?token= when the address changed and a token is stored', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    await flow.storeToken(HOST_ID, TOKEN)

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })

    expect(result.usedToken).toBe(true)
    expect(result.reason).toBe('address-changed')
    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/?token=${TOKEN}`)
    expect(new URL(result.url as string).pathname).toBe('/')
  })

  it('opens with ?token= when the session was unauthorized', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    await flow.storeToken(HOST_ID, TOKEN)

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
      unauthorized: true,
    })

    expect(result.usedToken).toBe(true)
    expect(result.reason).toBe('unauthorized')
    expect(result.url).toBe(`https://[${IPV6}]:3080/?token=${TOKEN}`)
  })

  it('opens the plain URL when no token is stored', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })

    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/`)
    expect(result.usedToken).toBe(false)
    expect(result.reason).toBe('address-changed')
  })

  it('percent-encodes the token in the query', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    await flow.storeToken(HOST_ID, 'a b&c=d')

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })

    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/?token=a%20b%26c%3Dd`)
    expect(new URL(result.url as string).searchParams.get('token')).toBe('a b&c=d')
  })

  it('returns no URL when the host has no usable address', async () => {
    const { api } = fakeApi()
    const flow = makeFlow(api)
    const result = await flow.resolveOpenUrl(HOST_ID, { ipv6: null, port: 3080 })
    expect(result.url).toBeNull()
    expect(result.usedToken).toBe(false)
  })
})

describe('bootstrap flow — process restart recovery', () => {
  it('fetches and decrypts the ciphertext the plugin uploaded', async () => {
    const { privateKey, publicKeySpkiB64url } = await makeKeyPair()
    const ciphertext = publicEncryptOaep(publicKeySpkiB64url, TOKEN)
    const { api } = fakeApi({ ciphertext: bytesToBase64Url(ciphertext) })

    const flow = makeFlow(api, {
      keys: createMemoryBootstrapKeyStore([
        {
          deviceId: DEVICE_ID,
          privateKey,
          publicKeySpkiB64url,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
      ]),
    })

    const token = await flow.recoverBootstrapToken(HOST_ID)
    expect(token).toBe(TOKEN)
    expect(await flow.loadToken(HOST_ID)).toBe(TOKEN)
  })

  it('falls back to the plain URL when the ciphertext cannot be decrypted', async () => {
    const { privateKey, publicKeySpkiB64url } = await makeKeyPair()
    const { api } = fakeApi({ ciphertext: bytesToBase64Url(new Uint8Array(256)) })

    const flow = makeFlow(api, {
      keys: createMemoryBootstrapKeyStore([
        {
          deviceId: DEVICE_ID,
          privateKey,
          publicKeySpkiB64url,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
      ]),
    })

    // A wrong ciphertext must not throw into the UI.
    await expect(flow.recoverBootstrapToken(HOST_ID)).resolves.toBeNull()

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })
    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/`)
    expect(result.usedToken).toBe(false)
    expect(result.recovered).toBe(false)
  })

  it('falls back to the plain URL when the server has no ciphertext (404)', async () => {
    const { api } = fakeApi({ ciphertext: null })
    const flow = makeFlow(api)

    await expect(flow.recoverBootstrapToken(HOST_ID)).resolves.toBeNull()

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })
    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/`)
  })

  it('falls back to the plain URL when no private key is stored', async () => {
    const { api } = fakeApi({ ciphertext: 'AAAA' })
    const flow = makeFlow(api)

    await expect(flow.recoverBootstrapToken(HOST_ID)).resolves.toBeNull()
    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })
    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/`)
  })

  it('uses the recovered token right away when the address changed', async () => {
    const { privateKey, publicKeySpkiB64url } = await makeKeyPair()
    const ciphertext = publicEncryptOaep(publicKeySpkiB64url, TOKEN)
    const { api } = fakeApi({ ciphertext: bytesToBase64Url(ciphertext) })

    const flow = makeFlow(api, {
      keys: createMemoryBootstrapKeyStore([
        {
          deviceId: DEVICE_ID,
          privateKey,
          publicKeySpkiB64url,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
      ]),
    })

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })
    expect(result.recovered).toBe(true)
    expect(result.usedToken).toBe(true)
    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/?token=${TOKEN}`)
  })

  it('never throws when the network fails', async () => {
    const failing = {
      async registerBootstrapKey() {
        throw new Error('offline')
      },
      async getBootstrapCiphertext() {
        throw new Error('offline')
      },
    } as unknown as ApiClient
    const flow = makeFlow(failing)

    await expect(flow.ensureBootstrapKey()).resolves.toBe(false)
    await expect(flow.recoverBootstrapToken(HOST_ID)).resolves.toBeNull()
    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: NEW_IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })
    expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/`)
  })
})

describe('bootstrap flow — IndexedDB unavailable', () => {
  it('does not crash and keeps the ordinary flow working', async () => {
    const { api } = fakeApi()
    const original = globalThis.indexedDB
    try {
      delete (globalThis as { indexedDB?: IDBFactory }).indexedDB
      const flow = makeFlow(api, { tokens: undefined })
      // The default store falls back to the in-memory implementation.
      await flow.storeToken(HOST_ID, TOKEN)
      expect(await flow.loadToken(HOST_ID)).toBe(TOKEN)
      const result = await flow.resolveOpenUrl(HOST_ID, {
        ipv6: NEW_IPV6,
        port: 3080,
        remembered: { ipv6: IPV6 },
      })
      expect(result.url).toBe(`https://[${NEW_IPV6}]:3080/?token=${TOKEN}`)
    } finally {
      if (original !== undefined) {
        ;(globalThis as { indexedDB?: IDBFactory }).indexedDB = original
      }
    }
  })
})

describe('bootstrap flow — API surface', () => {
  it('does not call the server when the address did not change', async () => {
    const getBootstrapCiphertext = vi.fn(async () => {
      throw new Error('should not be called')
    })
    const api = {
      async registerBootstrapKey() {},
      getBootstrapCiphertext,
    } as unknown as ApiClient
    const flow = makeFlow(api)
    await flow.storeToken(HOST_ID, TOKEN)

    await flow.resolveOpenUrl(HOST_ID, {
      ipv6: IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })
    expect(getBootstrapCiphertext).not.toHaveBeenCalled()
  })
})

describe('bootstrap flow — unauthorized recovery (§16.4)', () => {
  it('recovers a token and uses it when the session was rejected', async () => {
    const { privateKey, publicKeySpkiB64url } = await makeKeyPair()
    const ciphertext = publicEncryptOaep(publicKeySpkiB64url, TOKEN)
    const { api } = fakeApi({ ciphertext: bytesToBase64Url(ciphertext) })

    const flow = makeFlow(api, {
      keys: createMemoryBootstrapKeyStore([
        {
          deviceId: DEVICE_ID,
          privateKey,
          publicKeySpkiB64url,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
      ]),
    })

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
      unauthorized: true,
    })

    expect(result.usedToken).toBe(true)
    expect(result.reason).toBe('unauthorized')
    expect(result.recovered).toBe(true)
    expect(result.url).toBe(`https://[${IPV6}]:3080/?token=${TOKEN}`)
  })

  it('recovers a token even when the address did not change', async () => {
    // The host's own session cookie cannot be observed from this page (a
    // cross-origin probe cannot tell 401 from 200), so the phone relies on the
    // ciphertext the plugin uploaded after a host restart (§16.3/§16.4).
    const { privateKey, publicKeySpkiB64url } = await makeKeyPair()
    const ciphertext = publicEncryptOaep(publicKeySpkiB64url, TOKEN)
    const { api } = fakeApi({ ciphertext: bytesToBase64Url(ciphertext) })

    const flow = makeFlow(api, {
      keys: createMemoryBootstrapKeyStore([
        {
          deviceId: DEVICE_ID,
          privateKey,
          publicKeySpkiB64url,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
      ]),
    })

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })

    expect(result.recovered).toBe(true)
    expect(result.usedToken).toBe(true)
    expect(result.reason).toBe('unauthorized')
    expect(result.url).toBe(`https://[${IPV6}]:3080/?token=${TOKEN}`)
  })

  it('does not ask the server when the device has no bootstrap key', async () => {
    const getBootstrapCiphertext = vi.fn(async () => {
      throw new Error('should not be called')
    })
    const api = {
      async registerBootstrapKey() {},
      getBootstrapCiphertext,
    } as unknown as ApiClient
    const flow = makeFlow(api)

    const result = await flow.resolveOpenUrl(HOST_ID, {
      ipv6: IPV6,
      port: 3080,
      remembered: { ipv6: IPV6 },
    })

    expect(getBootstrapCiphertext).not.toHaveBeenCalled()
    expect(result.url).toBe(`https://[${IPV6}]:3080/`)
    expect(result.usedToken).toBe(false)
  })
})
