/**
 * Bootstrap RSA-OAEP key pair (docs/CONTRACTS.md §16.4).
 *
 * The device key in `device-key.ts` is ECDSA P-256 and can only sign; WebCrypto
 * forbids using it for ECDH and its usages cannot be changed afterwards. The
 * launch-token relay therefore needs its **own** RSA-OAEP-256 / 2048 pair:
 *
 *   - the phone exports only the SPKI public key and registers it with the
 *     server (`POST /v1/devices/me/bootstrap-key`);
 *   - the plugin encrypts the DSH launch token with that public key and uploads
 *     only the ciphertext (§16.3);
 *   - the phone keeps the private key in IndexedDB with `extractable: false`, so
 *     no script can read its bytes back.
 *
 * The private key lives in its own object store (`bootstrap-keys`) inside the
 * shared `dsh-link` database: the existing `keys` store is never read or written
 * from here (§16.4).
 */
import { base64UrlToBytes, bytesToArrayBuffer, bufferToBase64Url } from './base64url.js'
import { BOOTSTRAP_KEY_STORE_NAME, openDshLinkDatabase } from './key-store.js'

export { BOOTSTRAP_KEY_STORE_NAME }

/**
 * Database version of the shared `dsh-link` database.
 *
 * The database is opened by exactly one function ({@link openDshLinkDatabase});
 * this constant only mirrors it for the tests that assert the contract.
 */
export const BOOTSTRAP_KEY_DATABASE_VERSION = 2

export const BOOTSTRAP_KEY_GENERATION = {
  name: 'RSA-OAEP',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
} as const

export const BOOTSTRAP_DECRYPT_ALGORITHM = { name: 'RSA-OAEP' } as const

export interface BootstrapKeyPair {
  readonly privateKey: CryptoKey
  readonly publicKey: CryptoKey
}

export interface StoredBootstrapKey {
  readonly deviceId: string
  readonly privateKey: CryptoKey
  /**
   * The public key in SPKI base64url.
   *
   * The private key is not extractable, so the public half cannot be derived
   * from it afterwards — it is stored next to it to allow re-registering the
   * key with the server after a failed registration (§16.4).
   */
  readonly publicKeySpkiB64url: string
  readonly createdAt: string
}

export class BootstrapKeyError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BootstrapKeyError'
  }
}

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () =>
      reject(request.error ?? new BootstrapKeyError('IndexedDB 读写失败'))
  })
}

/**
 * Open the shared `dsh-link` database.
 *
 * The device-key store owns the database and creates *all* object stores in one
 * idempotent upgrade handler, so the bootstrap key store exists no matter which
 * page opens the database first (§16.4).
 */
async function openDatabase(): Promise<IDBDatabase> {
  return openDshLinkDatabase('此浏览器不支持 IndexedDB，无法保存启动密钥')
}

/**
 * IndexedDB-backed store for the non-extractable private key.
 *
 * The private key is keyed by `deviceId` so a device that is re-registered can
 * keep its key and so several devices can share one browser profile.
 */
export class IndexedDbBootstrapKeyStore {
  async load(deviceId: string): Promise<StoredBootstrapKey | null> {
    const database = await openDatabase()
    try {
      const transaction = database.transaction(BOOTSTRAP_KEY_STORE_NAME, 'readonly')
      const value = await requestToPromise(
        transaction.objectStore(BOOTSTRAP_KEY_STORE_NAME).get(deviceId),
      )
      return isStoredBootstrapKey(value) ? value : null
    } finally {
      database.close()
    }
  }

  async save(record: StoredBootstrapKey): Promise<void> {
    const database = await openDatabase()
    try {
      const transaction = database.transaction(BOOTSTRAP_KEY_STORE_NAME, 'readwrite')
      await requestToPromise(
        transaction.objectStore(BOOTSTRAP_KEY_STORE_NAME).put(record, record.deviceId),
      )
    } finally {
      database.close()
    }
  }

  async clear(deviceId: string): Promise<void> {
    const database = await openDatabase()
    try {
      const transaction = database.transaction(BOOTSTRAP_KEY_STORE_NAME, 'readwrite')
      await requestToPromise(transaction.objectStore(BOOTSTRAP_KEY_STORE_NAME).delete(deviceId))
    } finally {
      database.close()
    }
  }
}

function isStoredBootstrapKey(value: unknown): value is StoredBootstrapKey {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Partial<StoredBootstrapKey>
  return (
    typeof record.deviceId === 'string' &&
    typeof record.createdAt === 'string' &&
    typeof record.publicKeySpkiB64url === 'string' &&
    typeof record.privateKey === 'object' &&
    record.privateKey !== null
  )
}

/** In-memory key store for tests and for browsers without IndexedDB. */
export function createMemoryBootstrapKeyStore(
  initialRecords: readonly StoredBootstrapKey[] = [],
): IndexedDbBootstrapKeyStore {
  const records = new Map<string, StoredBootstrapKey>()
  for (const record of initialRecords) records.set(record.deviceId, record)
  return {
    async load(deviceId) {
      return records.get(deviceId) ?? null
    },
    async save(record) {
      records.set(record.deviceId, record)
    },
    async clear(deviceId) {
      records.delete(deviceId)
    },
  } as IndexedDbBootstrapKeyStore
}

/** Generate the RSA-OAEP pair; the private half is never extractable. */
export async function generateBootstrapKey(
  subtle: SubtleCrypto = crypto.subtle,
): Promise<BootstrapKeyPair> {
  const pair = (await subtle.generateKey(
    BOOTSTRAP_KEY_GENERATION,
    false,
    ['encrypt', 'decrypt'],
  )) as CryptoKeyPair
  return { privateKey: pair.privateKey, publicKey: pair.publicKey }
}

/** Export the public half as SPKI base64url — the form the server stores. */
export async function exportBootstrapPublicKey(
  publicKey: CryptoKey,
  subtle: SubtleCrypto = crypto.subtle,
): Promise<string> {
  if (publicKey.type !== 'public') {
    throw new BootstrapKeyError('只能导出公钥')
  }
  const spki = await subtle.exportKey('spki', publicKey)
  return bufferToBase64Url(spki)
}

/**
 * Decrypt a ciphertext produced by the plugin (`crypto.publicEncrypt` with
 * RSA-OAEP / SHA-256) and return the plaintext launch token.
 *
 * Any failure (wrong key, tampered ciphertext, malformed base64url) is reported
 * as a `BootstrapKeyError` so the caller can silently fall back.
 */
export async function decryptBootstrapToken(
  privateKey: CryptoKey,
  ciphertextB64url: string,
  subtle: SubtleCrypto = crypto.subtle,
): Promise<string> {
  if (privateKey.type !== 'private') {
    throw new BootstrapKeyError('解密必须使用私钥')
  }
  let plaintext: ArrayBuffer
  try {
    plaintext = await subtle.decrypt(
      BOOTSTRAP_DECRYPT_ALGORITHM,
      privateKey,
      bytesToArrayBuffer(base64UrlToBytes(ciphertextB64url)),
    )
  } catch (_cause) {
    throw new BootstrapKeyError('启动令牌解密失败')
  }
  try {
    return new TextDecoder().decode(plaintext)
  } catch (_cause) {
    throw new BootstrapKeyError('启动令牌解密失败')
  }
}
