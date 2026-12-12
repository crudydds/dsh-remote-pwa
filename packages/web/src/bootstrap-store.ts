/**
 * Bootstrap launch-token storage (docs/CONTRACTS.md §16.4).
 *
 * The DSH launch token is a process-level bearer credential: it survives an IPv6
 * address change (the process did not restart) but rotates on restart. The plugin
 * publishes the token to the phone either through the scanned QR link or, after a
 * process restart, as an RSA-OAEP ciphertext that only this device can decrypt.
 *
 * The plaintext token lives in IndexedDB next to the device private key. It is
 * keyed by `hostId` because one device may be bound to several hosts, each with
 * its own token.
 *
 * The IndexedDB store lives in the same database as the device keys
 * (`dsh-link`) but in its own object store, so the existing `keys` store is never
 * touched (§16.4).
 */
import { BOOTSTRAP_TOKEN_STORE_NAME, openDshLinkDatabase } from './key-store.js'

export { BOOTSTRAP_TOKEN_STORE_NAME }

/** Object store for the launch tokens; deliberately separate from `keys`. */
export const BOOTSTRAP_STORE_NAME = BOOTSTRAP_TOKEN_STORE_NAME

/**
 * Database version of the shared `dsh-link` database.
 *
 * The database is opened by exactly one function ({@link openDshLinkDatabase});
 * this constant only mirrors it for the tests that assert the contract.
 */
export const BOOTSTRAP_DATABASE_VERSION = 2

export interface StoredBootstrapToken {
  readonly hostId: string
  readonly token: string
  readonly storedAt: string
}

export interface BootstrapTokenStore {
  /** Load the token saved for a host, or `null` when nothing is stored. */
  load(hostId: string): Promise<StoredBootstrapToken | null>
  /** Save (or replace) the token of a host. */
  save(record: StoredBootstrapToken): Promise<void>
  /** Forget the token of a host. */
  clear(hostId: string): Promise<void>
}

export class BootstrapStoreError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BootstrapStoreError'
  }
}

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () =>
      reject(request.error ?? new BootstrapStoreError('IndexedDB 读写失败'))
  })
}

/**
 * Open the shared `dsh-link` database.
 *
 * The device-key store owns the database and creates *all* object stores in one
 * idempotent upgrade handler, so the token store exists no matter which page
 * opens the database first (§16.4).
 */
async function openDatabase(): Promise<IDBDatabase> {
  return openDshLinkDatabase('此浏览器不支持 IndexedDB，无法保存启动令牌')
}

/** IndexedDB-backed store used by the real pages. */
export class IndexedDbBootstrapStore implements BootstrapTokenStore {
  async load(hostId: string): Promise<StoredBootstrapToken | null> {
    const database = await openDatabase()
    try {
      const transaction = database.transaction(BOOTSTRAP_STORE_NAME, 'readonly')
      const value = await requestToPromise(
        transaction.objectStore(BOOTSTRAP_STORE_NAME).get(hostId),
      )
      return isStoredBootstrapToken(value) ? value : null
    } finally {
      database.close()
    }
  }

  async save(record: StoredBootstrapToken): Promise<void> {
    const database = await openDatabase()
    try {
      const transaction = database.transaction(BOOTSTRAP_STORE_NAME, 'readwrite')
      await requestToPromise(
        transaction.objectStore(BOOTSTRAP_STORE_NAME).put(record, record.hostId),
      )
    } finally {
      database.close()
    }
  }

  async clear(hostId: string): Promise<void> {
    const database = await openDatabase()
    try {
      const transaction = database.transaction(BOOTSTRAP_STORE_NAME, 'readwrite')
      await requestToPromise(transaction.objectStore(BOOTSTRAP_STORE_NAME).delete(hostId))
    } finally {
      database.close()
    }
  }
}

function isStoredBootstrapToken(value: unknown): value is StoredBootstrapToken {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Partial<StoredBootstrapToken>
  return (
    typeof record.hostId === 'string' &&
    typeof record.token === 'string' &&
    typeof record.storedAt === 'string'
  )
}

/**
 * In-memory implementation for tests and for browsers where IndexedDB is blocked
 * (private mode). Mirrors `createMemoryDeviceKeyStore` in `key-store.ts`.
 */
export function createMemoryBootstrapStore(
  initialRecords: readonly StoredBootstrapToken[] = [],
): BootstrapTokenStore {
  const records = new Map<string, StoredBootstrapToken>()
  for (const record of initialRecords) records.set(record.hostId, record)
  return {
    async load(hostId) {
      return records.get(hostId) ?? null
    },
    async save(record) {
      records.set(record.hostId, record)
    },
    async clear(hostId) {
      records.delete(hostId)
    },
  }
}

/**
 * Pick a working store: IndexedDB when available, the in-memory one otherwise.
 *
 * A blocked IndexedDB must never break the page, so the fallback is silent —
 * the token then only lives for the current page session.
 */
export function createBootstrapStore(): BootstrapTokenStore {
  if (typeof indexedDB === 'undefined') return createMemoryBootstrapStore()
  return new IndexedDbBootstrapStore()
}
