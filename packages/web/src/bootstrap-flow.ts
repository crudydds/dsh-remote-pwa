/**
 * Bootstrap token flow: registration, import and automatic recovery (§16.4).
 *
 * Everything that talks to the network lives here so the pages stay thin and the
 * interesting behaviour is unit-testable:
 *
 *   - `ensureBootstrapKey` — generate the RSA-OAEP pair once and register its
 *     public key with the server (idempotent: an existing key is reused, and a
 *     failed registration is retried on the next call).
 *   - `importBootstrapLink` — parse a scanned / pasted link and store the token.
 *   - `recoverBootstrapToken` — after a host process restart, fetch the
 *     ciphertext the plugin uploaded and decrypt it with the device private key.
 *
 * **Every failure is silent**: a missing key, a 404, a decrypt error or a
 * network problem must never turn into a blocking error page — the phone just
 * falls back to the ordinary "open the host" flow (§16.4).
 */
import type { ApiClient } from './api.js'
import {
  BOOTSTRAP_KEY_STORE_NAME,
  decryptBootstrapToken,
  exportBootstrapPublicKey,
  generateBootstrapKey,
  IndexedDbBootstrapKeyStore,
  type StoredBootstrapKey,
} from './bootstrap-key.js'
import {
  buildHostOpenUrl,
  hasAddressChanged,
  parseBootstrapFragment,
  type BootstrapParseFailure,
  type BootstrapPayload,
  type HostAddressMemory,
  type RecoveryReason,
} from './bootstrap-link.js'
import {
  createBootstrapStore,
  type BootstrapTokenStore,
  type StoredBootstrapToken,
} from './bootstrap-store.js'

export interface BootstrapKeyStoreLike {
  load(deviceId: string): Promise<StoredBootstrapKey | null>
  save(record: StoredBootstrapKey): Promise<void>
}

export interface BootstrapFlowOptions {
  readonly api: ApiClient
  readonly tokens?: BootstrapTokenStore
  readonly keys?: BootstrapKeyStoreLike
  /** The device id the key is registered for. */
  readonly deviceId: string
  /** Injectable clock, so tests can assert `storedAt`. */
  readonly now?: () => Date
}

export interface BootstrapFlow {
  /** Make sure a bootstrap key exists and its public key is registered. */
  ensureBootstrapKey(): Promise<boolean>
  /** Parse a link fragment / pasted link and store the token. */
  importBootstrapLink(value: string): Promise<BootstrapImportResult>
  /** Store a token for a host directly (e.g. after a server push). */
  storeToken(hostId: string, token: string): Promise<void>
  /** Load the token saved for a host, or `null`. */
  loadToken(hostId: string): Promise<string | null>
  /** Forget the token of a host. */
  clearToken(hostId: string): Promise<void>
  /**
   * Fetch the ciphertext the plugin uploaded for this device and decrypt it.
   * Returns `null` when nothing is stored, the host is unknown, the key is gone
   * or the ciphertext cannot be decrypted.
   */
  recoverBootstrapToken(hostId: string): Promise<string | null>
  /**
   * Build the URL used to open a host: plain, or with `?token=` when a
   * recovery signal fired and a token is available.
   */
  resolveOpenUrl(hostId: string, options: ResolveOpenUrlOptions): Promise<ResolveOpenUrlResult>
}

export type BootstrapImportResult =
  | { readonly ok: true; readonly payload: BootstrapPayload }
  | { readonly ok: false; readonly reason: BootstrapParseFailure }

/** Options for {@link BootstrapFlow.resolveOpenUrl}. */
export interface ResolveOpenUrlOptions {
  readonly ipv6: string | null
  readonly port?: number | null
  /** The address used the last time this host was opened. */
  readonly remembered?: HostAddressMemory | null
  /** Set when the session was rejected (401) after opening the host. */
  readonly unauthorized?: boolean
  /** Skip the network round-trip (e.g. the host already answered). */
  readonly skipRecovery?: boolean
}

export interface ResolveOpenUrlResult {
  readonly url: string | null
  /** `true` when the URL carries a launch token. */
  readonly usedToken: boolean
  /** Why the token was used, or `null` for a plain open. */
  readonly reason: RecoveryReason | null
  /** `true` when a fresh token was fetched from the server for this host. */
  readonly recovered: boolean
}

function defaultNow(): Date {
  return new Date()
}

/**
 * Build the flow used by the pages.
 *
 * The default stores are the IndexedDB ones; a browser that blocks IndexedDB
 * falls back to the in-memory implementation so the page still works (§16.4).
 */
export function createBootstrapFlow(options: BootstrapFlowOptions): BootstrapFlow {
  const api = options.api
  const tokens = options.tokens ?? createBootstrapStore()
  const keys = options.keys ?? new IndexedDbBootstrapKeyStore()
  const now = options.now ?? defaultNow

  async function ensureBootstrapKey(): Promise<boolean> {
    try {
      const existing = await keys.load(options.deviceId)
      if (existing === null) {
        const pair = await generateBootstrapKey()
        const publicKeySpkiB64url = await exportBootstrapPublicKey(pair.publicKey)
        await keys.save({
          deviceId: options.deviceId,
          privateKey: pair.privateKey,
          publicKeySpkiB64url,
          createdAt: now().toISOString(),
        })
        await api.registerBootstrapKey({ publicKeySpkiB64url })
        return true
      }
      // A key already exists; its public key may still be unregistered (a
      // previous attempt failed), so re-register it every time — the server
      // overwrites the stored value, which is idempotent (§16.2).
      await api.registerBootstrapKey({ publicKeySpkiB64url: existing.publicKeySpkiB64url })
      return true
    } catch {
      // A missing WebCrypto implementation or a blocked IndexedDB must not
      // break the page: the phone simply keeps the ordinary flow.
      return false
    }
  }

  async function storeToken(hostId: string, token: string): Promise<void> {
    const record: StoredBootstrapToken = {
      hostId,
      token,
      storedAt: now().toISOString(),
    }
    await tokens.save(record)
  }

  async function loadToken(hostId: string): Promise<string | null> {
    const record = await tokens.load(hostId)
    return record === null ? null : record.token
  }

  async function clearToken(hostId: string): Promise<void> {
    await tokens.clear(hostId)
  }

  async function importBootstrapLink(value: string): Promise<BootstrapImportResult> {
    const parsed = parseBootstrapFragment(value)
    if (!parsed.ok) return { ok: false, reason: parsed.reason }
    await storeToken(parsed.payload.hostId, parsed.payload.token)
    return { ok: true, payload: parsed.payload }
  }

  async function recoverBootstrapToken(hostId: string): Promise<string | null> {
    try {
      const record = await keys.load(options.deviceId)
      if (record === null) return null
      const ciphertext = await api.getBootstrapCiphertext(hostId)
      const token = await decryptBootstrapToken(record.privateKey, ciphertext.ciphertextB64url)
      if (token === '') return null
      await storeToken(hostId, token)
      return token
    } catch {
      // 404, no key, tampered ciphertext, offline: all fall back silently.
      return null
    }
  }

  async function resolveOpenUrl(
    hostId: string,
    options2: ResolveOpenUrlOptions,
  ): Promise<ResolveOpenUrlResult> {
    const base = buildHostOpenUrl({ ipv6: options2.ipv6, port: options2.port })
    if (base === null) {
      return { url: null, usedToken: false, reason: null, recovered: false }
    }

    const addressChanged = hasAddressChanged(options2.remembered ?? null, options2.ipv6)
    const reason: RecoveryReason | null = addressChanged
      ? 'address-changed'
      : options2.unauthorized === true
        ? 'unauthorized'
        : null

    let token = await loadToken(hostId).catch(() => null)
    let recovered = false

    if (token === null && options2.skipRecovery !== true) {
      // The host process may have restarted: ask the server for the ciphertext
      // the plugin uploaded for this device.
      //
      // The attempt also happens when the address did **not** change: the
      // host's own session cookie is bound to the authority and expires on its
      // own (30 days, §16.0), and the host's DSH web UI cannot be observed
      // from this page (a cross-origin probe cannot tell 401 from 200), so the
      // only reliable signal left is "no token stored but a device key exists".
      // `recoverBootstrapToken` returns `null` before any request when there
      // is no device key, so a device without a key pays nothing.
      const fresh = await recoverBootstrapToken(hostId)
      if (fresh !== null) {
        token = fresh
        recovered = true
      }
    }

    const effectiveReason: RecoveryReason | null =
      reason ?? (recovered ? 'unauthorized' : null)

    if (effectiveReason === null || token === null || token.trim() === '') {
      return { url: base, usedToken: false, reason: effectiveReason, recovered }
    }
    return {
      url: buildHostOpenUrl({ ipv6: options2.ipv6, port: options2.port }, token),
      usedToken: true,
      reason: effectiveReason,
      recovered,
    }
  }

  return {
    ensureBootstrapKey,
    importBootstrapLink,
    storeToken,
    loadToken,
    clearToken,
    recoverBootstrapToken,
    resolveOpenUrl,
  }
}

export { BOOTSTRAP_KEY_STORE_NAME }
