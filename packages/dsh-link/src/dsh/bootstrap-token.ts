import type { Logger } from '@dsh-link/shared'
import type {
  EventContextLike,
  RemoteConnectionLike,
  WebAppLike,
  WebServerLike,
} from './context.js'
import { scrubSecrets } from './redact.js'

/**
 * Capture the DSH process launch token in memory, docs/CONTRACTS.md §16.3.
 *
 * The token is the `?token=` query value of the URL DSH prints for `dsh web`
 * (`dsh-host-authentication-token/src/index.ts:152-154`). It is 32 random bytes as
 * base64url (43 characters), **opaque**, process-scoped, reusable, and rotates only
 * when the Host process restarts. It is never persisted here, never sent to the
 * registration service in clear, and never written to a log unscrubbed.
 *
 * **Two equivalent sources, chosen by availability, in this order:**
 *
 * 1. `webserver/entry-url` — the collecting event `dsh-web-app` emits at startup
 *    (`dsh-web-app/src/index.ts:238`) and the Remote plugin emits on demand
 *    (`dsh-client-remote-connection/src/index.ts:195-205`). The token provider
 *    appends the authenticated URL as one entry, so this source is both a
 *    subscription ({@link LaunchTokenSource.start}) and a pull (this class emits
 *    the event itself, exactly like the Remote plugin's `tokenLoginUrl()`).
 * 2. `remoteConnection.loginUrl()` — the owner-side API
 *    (`dsh-client-remote-connection/src/index.ts:232-238`, `@Remote` +
 *    `requireOwner()`). Used when the event is unavailable in the running DSH
 *    build (or produced no entry), and skipped silently when it throws (token
 *    login disabled).
 *
 * A URL without a `token` parameter is **"no token yet"**: no error, no
 * degradation, no state transition. Callers poll {@link LaunchTokenSource.token}
 * or wait for the change callback.
 */

/** The collecting Cordis event that carries the authenticated entry URLs. */
export const ENTRY_URL_EVENT = 'webserver/entry-url'

/** The slice of the Host context this source needs (all services are read lazily). */
export interface LaunchTokenContextLike extends EventContextLike {
  get(key: string): unknown
}

export interface LaunchTokenSourceOptions {
  readonly ctx: LaunchTokenContextLike
  readonly logger: Logger
  /**
   * Called once per *change* of the captured token. Never called with the same
   * value twice; never called for "no token".
   */
  readonly onTokenChange?: (token: string) => void
}

/**
 * The `token` query parameter of one URL, or `null` when absent/unparsable.
 *
 * The value is returned verbatim: the token is opaque, so it is never decoded,
 * length-checked or parsed.
 */
export function tokenFromUrl(value: unknown): string | null {
  if (typeof value !== 'string' || value === '') return null
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return null
  }
  const token = url.searchParams.get('token')
  return token === null || token === '' ? null : token
}

/** The first `token` found among `webserver/entry-url` entries, or `null`. */
export function tokenFromEntryUrls(entries: unknown): string | null {
  if (!Array.isArray(entries)) return null
  for (const entry of entries) {
    if (typeof entry !== 'object' || entry === null) continue
    const token = tokenFromUrl((entry as { url?: unknown }).url)
    if (token !== null) return token
  }
  return null
}

/**
 * Memory-only holder for the launch token.
 *
 * `start()` subscribes (optional — the event may not exist), `refresh()` pulls a
 * token from the event or from the owner API. Neither method throws and neither
 * writes anything: the token lives in one private field for the lifetime of the
 * plugin instance.
 */
export class LaunchTokenSource {
  readonly #options: LaunchTokenSourceOptions
  #token: string | null = null
  #disposer: (() => void) | null = null
  #started = false

  constructor(options: LaunchTokenSourceOptions) {
    this.#options = options
  }

  /** The captured token, or `null` while DSH has not produced one yet. */
  get token(): string | null {
    return this.#token
  }

  /**
   * Subscribe to `webserver/entry-url`. Returns `false` when the running DSH build
   * has no such event (or the subscription threw), in which case the caller relies
   * on {@link refresh} → `remoteConnection.loginUrl()`.
   */
  start(): boolean {
    if (this.#started) return this.#disposer !== null
    this.#started = true
    const { ctx } = this.#options
    const on = ctx.on
    if (typeof on !== 'function') {
      this.#debug('the webserver/entry-url event is unavailable; falling back to remoteConnection.loginUrl()')
      return false
    }
    try {
      const disposer = on.call(ctx, ENTRY_URL_EVENT, (...args: unknown[]) => {
        this.#onEntryUrl(args)
      })
      if (typeof disposer === 'function') this.#disposer = disposer
      return true
    } catch (error) {
      this.#debug('subscribing to webserver/entry-url failed; falling back to remoteConnection.loginUrl()', error)
      return false
    }
  }

  /** Drop the subscription (plugin teardown). Safe to call more than once. */
  stop(): void {
    const disposer = this.#disposer
    this.#disposer = null
    this.#started = false
    if (disposer === null) return
    try {
      disposer()
    } catch (error) {
      this.#debug('dropping the webserver/entry-url subscription failed', error)
    }
  }

  /**
   * Pull the token: emit `webserver/entry-url` and read the collected entries
   * (source 1), then fall back to `remoteConnection.loginUrl()` (source 2).
   *
   * Already holding the token short-circuits the network- and owner-API-free path:
   * the token only changes when the Host process restarts.
   *
   * @returns the token, or `null` when DSH has not produced one yet.
   */
  async refresh(): Promise<string | null> {
    if (this.#token !== null) return this.#token
    const collected = this.#emitEntryUrl()
    if (collected !== null) return collected
    return this.#fromLoginUrl()
  }

  /**
   * Listeners run in registration order and the token provider may append *after*
   * this listener, so the entry array is inspected once the dispatch finished —
   * synchronously when the token is already there, in a microtask otherwise.
   */
  #onEntryUrl(args: readonly unknown[]): void {
    const entries = args[1]
    const immediate = tokenFromEntryUrls(entries)
    if (immediate !== null) {
      this.#accept(immediate, 'webserver/entry-url')
      return
    }
    queueMicrotask(() => {
      const late = tokenFromEntryUrls(entries)
      if (late !== null) this.#accept(late, 'webserver/entry-url')
    })
  }

  /** Source 1: emit the collecting event ourselves and read what the providers added. */
  #emitEntryUrl(): string | null {
    const { ctx } = this.#options
    const emit = ctx.emit
    if (typeof emit !== 'function') return null
    const webServer = ctx.get('webServer')
    if (typeof webServer !== 'object' || webServer === null) return null
    const baseUrl = this.#advertisedBaseUrl(webServer)
    if (baseUrl === null) return null
    const entries: unknown[] = []
    try {
      emit.call(ctx, webServer, ENTRY_URL_EVENT, baseUrl, entries)
    } catch (error) {
      this.#debug('emitting webserver/entry-url failed', error)
      return null
    }
    const token = tokenFromEntryUrls(entries)
    if (token !== null) this.#accept(token, 'webserver/entry-url')
    return token
  }

  /** The advertised base URL; never the token URL itself (`getAdvertisedUrl()` has no token). */
  #advertisedBaseUrl(webServer: object): string | null {
    const webApp = this.#options.ctx.get('webApp') as WebAppLike | undefined
    if (webApp !== undefined && typeof webApp.getAdvertisedUrl === 'function') {
      try {
        const advertised = webApp.getAdvertisedUrl()
        if (typeof advertised === 'string' && advertised !== '') return advertised
      } catch (error) {
        this.#debug('reading the advertised Web URL failed', error)
      }
    }
    const getOrigin = (webServer as WebServerLike).getOrigin
    if (typeof getOrigin === 'function') {
      try {
        const origin = getOrigin.call(webServer)
        if (typeof origin === 'string' && origin !== '') return origin
      } catch {
        return null
      }
    }
    return null
  }

  /** Source 2: owner-side `loginUrl()`; a throw means "token login unavailable", not an error. */
  async #fromLoginUrl(): Promise<string | null> {
    const connection = this.#options.ctx.get('remoteConnection') as RemoteConnectionLike | undefined
    if (connection === undefined || typeof connection.loginUrl !== 'function') {
      this.#debug('no launch token source is available yet')
      return null
    }
    try {
      const token = tokenFromUrl(await connection.loginUrl())
      if (token !== null) this.#accept(token, 'remoteConnection.loginUrl()')
      return token
    } catch (error) {
      this.#debug('remoteConnection.loginUrl() is unavailable', error)
      return null
    }
  }

  /** Store a changed token and notify exactly once per new value. */
  #accept(token: string, source: string): void {
    if (token === this.#token) return
    this.#token = token
    // The token itself is never logged: only the source that produced it.
    this.#options.logger.debug(`dsh-link: captured a new DSH launch token via ${source}`)
    try {
      this.#options.onTokenChange?.(token)
    } catch (error) {
      this.#debug('a launch-token change handler failed', error)
    }
  }

  #debug(message: string, error?: unknown): void {
    if (error === undefined) {
      this.#options.logger.debug(`dsh-link: ${message}`)
      return
    }
    const detail = error instanceof Error ? error.message : String(error)
    this.#options.logger.debug(`dsh-link: ${message}: ${scrubSecrets(detail)}`)
  }
}
