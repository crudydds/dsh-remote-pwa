/**
 * Device key storage.
 *
 * The non-extractable private key lives in IndexedDB (`dsh-link` / store `keys`,
 * keyed by `deviceId`). IndexedDB can structured-clone a `CryptoKey`, so the key is
 * usable for signing but its bytes can never be read by script.
 *
 * `localStorage` only holds the current `deviceId` pointer: it is not secret and
 * losing it is recoverable (re-register or use a recovery code).
 *
 * **The `dsh-link` database is opened through exactly one function**
 * ({@link openDshLinkDatabase}). Several stores share it (§16.4): the device
 * keys, the bootstrap RSA-OAEP key and the bootstrap launch tokens. IndexedDB
 * refuses an open with a *lower* version than the database already has
 * (`VersionError`), so every opener must use the same version and the same
 * idempotent `onupgradeneeded` handler — otherwise a page that opens the
 * database first "wins" and the other stores are never created.
 */
import type { PublicKeyJwk } from '@dsh-link/shared'

export const KEY_DATABASE_NAME = 'dsh-link'
/**
 * Database version of the shared `dsh-link` database.
 *
 * v1 — the device keys (`keys`).
 * v2 — the bootstrap stores (§16.4): `bootstrap-keys` and `bootstrap-tokens`.
 *
 * The upgrade only *adds* object stores, so the existing `keys` records of an
 * already signed-in device survive the upgrade untouched.
 */
export const KEY_DATABASE_VERSION = 2
export const KEY_STORE_NAME = 'keys'
export const CURRENT_DEVICE_STORAGE_KEY = 'dsh-link:current-device-id'

export interface StoredDeviceKey {
  readonly deviceId: string
  readonly privateKey: CryptoKey
  readonly publicKeyJwk: PublicKeyJwk
  readonly deviceName: string
  readonly platform: string
  readonly createdAt: string
}

export interface DeviceKeyStore {
  /** The device this browser last registered/logged in as, if any. */
  loadCurrent(): Promise<StoredDeviceKey | null>
  /** Load a key by device id (recovery rotates the key under the same id). */
  load(deviceId: string): Promise<StoredDeviceKey | null>
  /** Persist (or rotate) a key and make it the current device. */
  save(record: StoredDeviceKey): Promise<void>
  /** Forget the key of a revoked/deleted device. */
  clear(deviceId: string): Promise<void>
}

export class DeviceStoreError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DeviceStoreError'
  }
}

function readCurrentDeviceId(): string | null {
  try {
    return localStorage.getItem(CURRENT_DEVICE_STORAGE_KEY)
  } catch {
    return null
  }
}

function writeCurrentDeviceId(deviceId: string | null): void {
  try {
    if (deviceId === null) localStorage.removeItem(CURRENT_DEVICE_STORAGE_KEY)
    else localStorage.setItem(CURRENT_DEVICE_STORAGE_KEY, deviceId)
  } catch {
    // Private-mode Safari can refuse storage; the app still works for this session.
  }
}

/**
 * Every object store of the shared `dsh-link` database.
 *
 * The bootstrap stores are named here so that the single upgrade handler can
 * create them together with the device keys; the bootstrap modules import the
 * names from their own module (which re-exports them) to keep one source of
 * truth per store.
 */
export const BOOTSTRAP_KEY_STORE_NAME = 'bootstrap-keys'
export const BOOTSTRAP_TOKEN_STORE_NAME = 'bootstrap-tokens'

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new DeviceStoreError('IndexedDB 读写失败'))
  })
}

/**
 * Open the shared `dsh-link` database and make sure every object store exists.
 *
 * This is the **only** function in the app that calls `indexedDB.open` for this
 * database. All stores are created in one idempotent upgrade handler, so the
 * order in which the pages open the database does not matter: whoever opens it
 * first creates *all* stores.
 *
 * The upgrade only adds object stores — the `keys` records of an existing
 * device are never touched.
 *
 * @param errorMessage - the message used when IndexedDB itself is unavailable.
 */
export async function openDshLinkDatabase(
  errorMessage = '此浏览器不支持 IndexedDB，无法保存设备密钥',
): Promise<IDBDatabase> {
  if (typeof indexedDB === 'undefined') {
    throw new DeviceStoreError(errorMessage)
  }
  return new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open(KEY_DATABASE_NAME, KEY_DATABASE_VERSION)
    request.onupgradeneeded = () => {
      const database = request.result
      for (const store of [KEY_STORE_NAME, BOOTSTRAP_KEY_STORE_NAME, BOOTSTRAP_TOKEN_STORE_NAME]) {
        if (!database.objectStoreNames.contains(store)) {
          database.createObjectStore(store)
        }
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new DeviceStoreError('无法打开 IndexedDB'))
    request.onblocked = () => reject(new DeviceStoreError('IndexedDB 被其他页面占用，请关闭其他页面后重试'))
  })
}

/** IndexedDB-backed store used by the real pages. */
export class IndexedDbDeviceKeyStore implements DeviceKeyStore {
  async loadCurrent(): Promise<StoredDeviceKey | null> {
    const deviceId = readCurrentDeviceId()
    if (deviceId === null) return null
    const record = await this.load(deviceId)
    if (record === null) writeCurrentDeviceId(null)
    return record
  }

  async load(deviceId: string): Promise<StoredDeviceKey | null> {
    const database = await openDshLinkDatabase()
    try {
      const transaction = database.transaction(KEY_STORE_NAME, 'readonly')
      const value = await requestToPromise(transaction.objectStore(KEY_STORE_NAME).get(deviceId))
      if (!isStoredDeviceKey(value)) return null
      return value
    } finally {
      database.close()
    }
  }

  async save(record: StoredDeviceKey): Promise<void> {
    const database = await openDshLinkDatabase()
    try {
      const transaction = database.transaction(KEY_STORE_NAME, 'readwrite')
      await requestToPromise(transaction.objectStore(KEY_STORE_NAME).put(record, record.deviceId))
      writeCurrentDeviceId(record.deviceId)
    } finally {
      database.close()
    }
  }

  async clear(deviceId: string): Promise<void> {
    const database = await openDshLinkDatabase()
    try {
      const transaction = database.transaction(KEY_STORE_NAME, 'readwrite')
      await requestToPromise(transaction.objectStore(KEY_STORE_NAME).delete(deviceId))
      if (readCurrentDeviceId() === deviceId) writeCurrentDeviceId(null)
    } finally {
      database.close()
    }
  }
}

function isStoredDeviceKey(value: unknown): value is StoredDeviceKey {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Partial<StoredDeviceKey>
  return (
    typeof record.deviceId === 'string' &&
    typeof record.deviceName === 'string' &&
    typeof record.platform === 'string' &&
    typeof record.createdAt === 'string' &&
    typeof record.privateKey === 'object' &&
    record.privateKey !== null &&
    typeof record.publicKeyJwk === 'object' &&
    record.publicKeyJwk !== null
  )
}

/**
 * In-memory implementation for tests and for browsers where IndexedDB is blocked.
 * It never leaves the page, so nothing is persisted across reloads.
 */
export function createMemoryDeviceKeyStore(
  initialRecords: readonly StoredDeviceKey[] = [],
  currentDeviceId: string | null = null,
): DeviceKeyStore {
  const records = new Map<string, StoredDeviceKey>()
  for (const record of initialRecords) records.set(record.deviceId, record)
  let current = currentDeviceId ?? initialRecords.at(0)?.deviceId ?? null
  return {
    async loadCurrent() {
      return current === null ? null : (records.get(current) ?? null)
    },
    async load(deviceId: string) {
      return records.get(deviceId) ?? null
    },
    async save(record: StoredDeviceKey) {
      records.set(record.deviceId, record)
      current = record.deviceId
    },
    async clear(deviceId: string) {
      records.delete(deviceId)
      if (current === deviceId) current = null
    },
  }
}
