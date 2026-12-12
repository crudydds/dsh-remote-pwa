/**
 * Regression test for the shared `dsh-link` IndexedDB database (§16.4).
 *
 * The device keys, the bootstrap RSA-OAEP key and the bootstrap launch tokens
 * share **one** database. IndexedDB refuses an open with a lower version than
 * the database already has (`VersionError`), so a device that already had a
 * v1 database (only the `keys` store) must survive the upgrade to v2 without
 * losing its device key — and every store must exist afterwards, no matter
 * which page opened the database first.
 */
import { IDBFactory } from 'fake-indexeddb'
import { beforeEach, describe, expect, it } from 'vitest'

import {
  BOOTSTRAP_KEY_STORE_NAME,
  BOOTSTRAP_TOKEN_STORE_NAME,
  KEY_DATABASE_NAME,
  KEY_DATABASE_VERSION,
  KEY_STORE_NAME,
  openDshLinkDatabase,
} from '../src/key-store.ts'

const DEVICE_ID = '44444444-4444-4444-8444-444444444444'

/** A v1 database with only the `keys` store — the state of a signed-in phone. */
function openLegacyV1Database(factory: IDBFactory): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const request = factory.open(KEY_DATABASE_NAME, 1)
    request.onupgradeneeded = () => {
      const database = request.result
      if (!database.objectStoreNames.contains(KEY_STORE_NAME)) {
        database.createObjectStore(KEY_STORE_NAME)
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('open failed'))
  })
}

function putRecord(database: IDBDatabase, store: string, key: string, value: unknown): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(store, 'readwrite')
    const request = transaction.objectStore(store).put(value, key)
    request.onsuccess = () => resolve()
    request.onerror = () => reject(request.error ?? new Error('put failed'))
  })
}

function getRecord(database: IDBDatabase, store: string, key: string): Promise<unknown> {
  return new Promise<unknown>((resolve, reject) => {
    const transaction = database.transaction(store, 'readonly')
    const request = transaction.objectStore(store).get(key)
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('get failed'))
  })
}

describe('shared dsh-link database', () => {
  let factory: IDBFactory

  beforeEach(() => {
    factory = new IDBFactory()
    ;(globalThis as { indexedDB?: IDBFactory }).indexedDB = factory
  })

  it('uses version 2 for the shared database', () => {
    expect(KEY_DATABASE_VERSION).toBe(2)
  })

  it('keeps the existing device keys when upgrading a v1 database', async () => {
    const legacy = await openLegacyV1Database(factory)
    expect([...legacy.objectStoreNames]).toEqual([KEY_STORE_NAME])
    await putRecord(legacy, KEY_STORE_NAME, DEVICE_ID, {
      deviceId: DEVICE_ID,
      deviceName: '旧手机',
      platform: 'iOS',
      createdAt: '2026-12-01T00:00:00.000Z',
    })
    legacy.close()

    // The unified opener upgrades the database to v2.
    const database = await openDshLinkDatabase()
    try {
      // All three stores exist after the upgrade.
      expect([...database.objectStoreNames].sort()).toEqual(
        [BOOTSTRAP_KEY_STORE_NAME, BOOTSTRAP_TOKEN_STORE_NAME, KEY_STORE_NAME].sort(),
      )

      // The v1 device key record is still there — nothing was overwritten.
      const stored = await getRecord(database, KEY_STORE_NAME, DEVICE_ID)
      expect(stored).toMatchObject({ deviceId: DEVICE_ID, deviceName: '旧手机' })
    } finally {
      database.close()
    }
  })

  it('creates all three stores when the database is created from scratch', async () => {
    const database = await openDshLinkDatabase()
    try {
      expect([...database.objectStoreNames].sort()).toEqual(
        [BOOTSTRAP_KEY_STORE_NAME, BOOTSTRAP_TOKEN_STORE_NAME, KEY_STORE_NAME].sort(),
      )
    } finally {
      database.close()
    }
  })

  it('is idempotent: opening it again does not fail and keeps the stores', async () => {
    const first = await openDshLinkDatabase()
    first.close()
    const second = await openDshLinkDatabase()
    try {
      expect([...second.objectStoreNames].sort()).toEqual(
        [BOOTSTRAP_KEY_STORE_NAME, BOOTSTRAP_TOKEN_STORE_NAME, KEY_STORE_NAME].sort(),
      )
    } finally {
      second.close()
    }
  })

  it('never opens the database with a lower version than the one on disk', async () => {
    // A page that opened v2 first (the bootstrap stores) must not make the
    // device-key store fail with a VersionError.
    const database = await openDshLinkDatabase()
    database.close()

    const again = await openDshLinkDatabase()
    try {
      expect(again.version).toBe(KEY_DATABASE_VERSION)
    } finally {
      again.close()
    }
  })
})
