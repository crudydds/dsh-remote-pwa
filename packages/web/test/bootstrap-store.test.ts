import { describe, expect, it } from 'vitest'

import {
  BOOTSTRAP_STORE_NAME,
  createBootstrapStore,
  createMemoryBootstrapStore,
} from '../src/bootstrap-store.ts'

const HOST_A = '11111111-1111-4111-8111-111111111111'
const HOST_B = '22222222-2222-4222-8222-222222222222'

describe('memory bootstrap store', () => {
  it('round-trips a token', async () => {
    const store = createMemoryBootstrapStore()
    expect(await store.load(HOST_A)).toBeNull()

    await store.save({ hostId: HOST_A, token: 'token-a', storedAt: '2026-12-11T00:00:00.000Z' })

    const loaded = await store.load(HOST_A)
    expect(loaded).toEqual({
      hostId: HOST_A,
      token: 'token-a',
      storedAt: '2026-12-11T00:00:00.000Z',
    })
  })

  it('keeps the tokens of different hosts apart', async () => {
    const store = createMemoryBootstrapStore()
    await store.save({ hostId: HOST_A, token: 'token-a', storedAt: 'now' })
    await store.save({ hostId: HOST_B, token: 'token-b', storedAt: 'now' })

    expect((await store.load(HOST_A))?.token).toBe('token-a')
    expect((await store.load(HOST_B))?.token).toBe('token-b')
  })

  it('replaces a token for the same host', async () => {
    const store = createMemoryBootstrapStore()
    await store.save({ hostId: HOST_A, token: 'old', storedAt: 'now' })
    await store.save({ hostId: HOST_A, token: 'new', storedAt: 'later' })

    expect((await store.load(HOST_A))?.token).toBe('new')
  })

  it('clears a token', async () => {
    const store = createMemoryBootstrapStore()
    await store.save({ hostId: HOST_A, token: 'token-a', storedAt: 'now' })
    await store.clear(HOST_A)
    expect(await store.load(HOST_A)).toBeNull()
  })

  it('accepts initial records', async () => {
    const store = createMemoryBootstrapStore([
      { hostId: HOST_A, token: 'seed', storedAt: 'now' },
    ])
    expect((await store.load(HOST_A))?.token).toBe('seed')
  })
})

describe('createBootstrapStore', () => {
  it('uses its own object store, never the device key store', () => {
    expect(BOOTSTRAP_STORE_NAME).not.toBe('keys')
    expect(BOOTSTRAP_STORE_NAME).toBe('bootstrap-tokens')
  })

  it('falls back to the in-memory store when IndexedDB is unavailable', () => {
    const original = globalThis.indexedDB
    try {
      // Node has no IndexedDB, so the fallback must kick in without throwing.
      const store = createBootstrapStore()
      expect(store).toBeDefined()
      return expect(store.load(HOST_A)).resolves.toBeNull()
    } finally {
      if (original === undefined) delete (globalThis as { indexedDB?: IDBFactory }).indexedDB
      else (globalThis as { indexedDB?: IDBFactory }).indexedDB = original
    }
  })

  it('does not crash when IndexedDB is present but throws on open', async () => {
    const original = globalThis.indexedDB
    const broken = {
      open() {
        throw new Error('blocked')
      },
    } as unknown as IDBFactory
    try {
      ;(globalThis as { indexedDB?: IDBFactory }).indexedDB = broken
      const store = createBootstrapStore()
      // The IndexedDB store is selected, but every operation fails silently
      // through the caller's error handling instead of crashing the page.
      await expect(store.load(HOST_A)).rejects.toThrow()
    } finally {
      if (original === undefined) delete (globalThis as { indexedDB?: IDBFactory }).indexedDB
      else (globalThis as { indexedDB?: IDBFactory }).indexedDB = original
    }
  })
})
