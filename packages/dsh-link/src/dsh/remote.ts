import type { Logger, ProbeResult } from '@dsh-link/shared'
import type { FetchRouteLike, PluginContextLike } from './context.js'
import { scrubSecrets } from './redact.js'

/**
 * The plugin's Remote methods as plain Fetch routes on the shared `/api` channel,
 * docs/CONTRACTS.md §13.2.
 *
 * A plugin installed outside the DSH repository cannot import
 * `@deepseek-ai/dsh-typert-protocol` (a second Cordis copy would break service
 * identity) and Typert needs generated artifacts, so the five methods are registered
 * directly with `ctx.connection.fetch.register()`. `curl` and the settings card
 * therefore reach the same endpoint.
 *
 * **Two owner gates.** DSH admits only owner Peers to an exact Fetch route: the
 * shared-channel handler answers 403 for every other principal before a route
 * handler runs (`dsh-client-connection/src/rpc-host.ts:157`), and the `/api`
 * prefix itself is mounted `auth: 'required'` (`.../src/index.ts:126-134`). That
 * gate is real, but it is the framework's, it excludes the handler from the
 * decision, and `ConnectionFetchRoute.fetch` receives only a `Request`
 * (`.../src/rpc.ts:160`) — so the handler re-asserts the half it can see in
 * {@link admitRequest}: a JSON POST whose browser markers are same-origin, the
 * same fence `api-request-trust.ts:121-151` applies upstream. A cross-site
 * simple-form POST cannot satisfy it (a form cannot set `application/json`),
 * which is what keeps the destructive actions owner-only even if a future carrier
 * mounts these handlers behind a weaker admission.
 *
 * `revokeAllDevices` additionally needs `{ "confirm": true }` in its body: the
 * card asks the operator, and the Host refuses to rotate the signing key on a
 * request that did not say so (§13.4 is otherwise a one-way door for every
 * remote session).
 *
 * §13.3: the `connection`/`webserver` rows are rewritten by this plugin, and a row
 * reload drops registrations made through that service instance. The router never
 * caches a registration: `refresh()` tears the five routes down and registers them
 * again, once after every `edit()` and once per 30 s.
 */

export const ROUTES = {
  status: '/api/dshLink/status',
  bind: '/api/dshLink/bind',
  unbind: '/api/dshLink/unbind',
  revokeAllDevices: '/api/dshLink/revokeAllDevices',
  probe: '/api/dshLink/probe',
} as const

export type RemoteAction = keyof typeof ROUTES

/** Everything the routes need from the Host orchestration. */
export interface RemoteBridge {
  status(): Promise<unknown>
  bind(): Promise<unknown>
  unbind(): Promise<unknown>
  revokeAllDevices(): Promise<unknown>
  probe(): Promise<ProbeResult>
}

/** The registration registry slice the router uses (`ctx.get('connection')`). */
export interface ConnectionFetchHostLike {
  readonly fetch: { register(route: FetchRouteLike): () => Promise<void> }
}

function isConnectionHost(value: unknown): value is ConnectionFetchHostLike {
  if (typeof value !== 'object' || value === null) return false
  const fetch = (value as { fetch?: unknown }).fetch
  return (
    typeof fetch === 'object' &&
    fetch !== null &&
    typeof (fetch as { register?: unknown }).register === 'function'
  )
}

/** A handler failure with the status the card should see. */
export class RemoteRouteError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'RemoteRouteError'
    this.status = status
    this.code = code
  }
}

/** Actions the Host refuses to run without `{ "confirm": true }` in the body. */
const CONFIRM_REQUIRED: ReadonlySet<RemoteAction> = new Set<RemoteAction>(['revokeAllDevices'])

/**
 * The text the card may show. Deliberately fixed and code-keyed: an underlying
 * exception can quote a token, a URL or a filesystem path, so only the logger
 * (`scrubSecrets`ed) ever sees it.
 */
const PUBLIC_MESSAGE: Readonly<Record<string, string>> = {
  forbidden: 'the request did not pass the owner/request fence',
  invalid_body: 'the request body must be a JSON object',
  confirm_required: 'revokeAllDevices requires a {"confirm": true} body',
  not_bound: 'the host is not bound yet',
  internal: 'the host failed to complete the action',
}

/** Fixed card text for one failure code, docs/CONTRACTS.md §13.2. */
function publicMessage(code: string, status: number): string {
  const known = PUBLIC_MESSAGE[code]
  if (known !== undefined) return known
  if (code.startsWith('registration_')) return 'the registration service rejected the request'
  return status >= 500 ? 'the host failed to complete the action' : 'the host rejected the action'
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  })
}

/** One refusal in the same envelope the card renders successes in. */
function refuse(status: number, code: string, webAction: RemoteAction): Response {
  return json({ ok: false, action: webAction, error: { code, message: publicMessage(code, status) } }, status)
}

/** Normalized authority of `host` or `host:port` text, or undefined when unparsable. */
function parseAuthority(authority: string, scheme: 'http:' | 'https:'): URL | undefined {
  try {
    return new URL(`${scheme}//${authority}`)
  } catch {
    return undefined
  }
}

/**
 * Whether an `Origin` header names the same authority as the request's `Host`.
 * Ports normalize through the Origin's own scheme, exactly like the upstream
 * fence (`api-request-trust.ts:160-176`).
 */
function isSameAuthorityOrigin(origin: string, host: string): boolean {
  let originUrl: URL
  try {
    originUrl = new URL(origin)
  } catch {
    return false
  }
  // Only http(s) can name this listener: `null` (sandboxed iframe, file: page)
  // and every other scheme fail here rather than matching by hostname alone.
  const scheme =
    originUrl.protocol === 'https:' ? 'https:' : originUrl.protocol === 'http:' ? 'http:' : undefined
  if (scheme === undefined) return false
  const hostUrl = parseAuthority(host, scheme)
  return hostUrl !== undefined && originUrl.host === hostUrl.host
}

/** One header, normalized to `undefined` — `Headers.get()` answers `null` when absent. */
function header(request: Request, name: string): string | undefined {
  return request.headers.get(name) ?? undefined
}

/**
 * The handler-side half of the owner gate (§13.2).
 *
 * The framework already refuses a non-owner Peer before this handler is called
 * (`rpc-host.ts:157`), but the handler is the plugin's own trust boundary and the
 * registration API hands it only a `Request` (`rpc.ts:160`), so it re-checks what
 * a bearer of the session cookie cannot forge:
 *
 * - the route is a POST (already enforced by `methods`, restated for a carrier
 *   that ignores it);
 * - the body is declared `application/json` — the whole reason a cross-site
 *   `<form>` cannot reach these endpoints, since forms can only send
 *   `text/plain`, `multipart/form-data` or `application/x-www-form-urlencoded`;
 * - `Sec-Fetch-Site: cross-site` is never admitted;
 * - an attached `Origin` must equal `Host` (an absent Origin is fine: a
 *   same-origin `curl` sends none and the session cookie is what identifies it).
 *
 * @param request - the Fetch request the carrier handed the route.
 * @param webAction - action being served, for the refusal envelope.
 * @returns a refusal response, or null when the request may proceed.
 */
function admitRequest(request: Request, webAction: RemoteAction): Response | null {
  if (request.method !== 'POST') return refuse(403, 'forbidden', webAction)
  const mediaType = header(request, 'content-type')
    ?.split(';', 1)[0]
    ?.trim()
    .toLowerCase()
  if (mediaType !== 'application/json') return refuse(403, 'forbidden', webAction)
  if (header(request, 'sec-fetch-site') === 'cross-site') return refuse(403, 'forbidden', webAction)
  const host = header(request, 'host')
  const origin = header(request, 'origin')
  // A request that states an Origin but no Host cannot be proven same-origin;
  // one that states neither is a non-browser caller already admitted by the
  // framework's owner gate above.
  if (origin !== undefined && (host === undefined || !isSameAuthorityOrigin(origin, host))) {
    return refuse(403, 'forbidden', webAction)
  }
  return null
}

/**
 * Enforce the body-borne confirmation of a destructive action.
 *
 * @param request - the POST request whose body carries the confirmation.
 * @param webAction - action being served, for the refusal envelope.
 * @returns a 400 refusal, or null when `{ "confirm": true }` was supplied.
 */
async function confirmRequest(request: Request, webAction: RemoteAction): Promise<Response | null> {
  let body: unknown
  try {
    body = await request.json()
  } catch {
    return refuse(400, 'invalid_body', webAction)
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    return refuse(400, 'invalid_body', webAction)
  }
  return (body as { confirm?: unknown }).confirm === true
    ? null
    : refuse(400, 'confirm_required', webAction)
}

export interface RemoteRouterOptions {
  readonly ctx: PluginContextLike
  readonly bridge: RemoteBridge
  readonly logger: Logger
}

/** Registers, tears down and re-registers the five exact Fetch routes. */
export class RemoteRouter {
  readonly #options: RemoteRouterOptions
  #disposers: Array<() => Promise<void>> = []
  #queue: Promise<unknown> = Promise.resolve()
  #registered = false
  #revision = 0
  #disposed = false

  constructor(options: RemoteRouterOptions) {
    this.#options = options
  }

  /** True while this router believes its five routes are mounted. */
  get registered(): boolean {
    return this.#registered
  }

  /** How many times the routes were (re)mounted — evidence for the rig and the card. */
  get revision(): number {
    return this.#revision
  }

  /** True once the plugin teardown ran; no route is mounted and none can be. */
  get disposed(): boolean {
    return this.#disposed
  }

  #routes(): FetchRouteLike[] {
    const { bridge } = this.#options
    const define = (
      path: string,
      run: () => Promise<unknown>,
      webAction: RemoteAction,
    ): FetchRouteLike => ({
      path,
      methods: ['POST'],
      requestBody: 'buffered',
      fetch: async (request: Request): Promise<Response> => {
        const refused = admitRequest(request, webAction)
        if (refused !== null) {
          this.#options.logger.warn(`dsh-link: remote ${webAction} refused by the request fence (§13.2)`)
          return refused
        }
        if (CONFIRM_REQUIRED.has(webAction)) {
          const unconfirmed = await confirmRequest(request, webAction)
          if (unconfirmed !== null) {
            this.#options.logger.warn(`dsh-link: remote ${webAction} refused: no {"confirm": true} body`)
            return unconfirmed
          }
        }
        try {
          const data = await run()
          return json({ ok: true, action: webAction, data, at: new Date().toISOString() })
        } catch (error) {
          const failure =
            error instanceof RemoteRouteError
              ? error
              : new RemoteRouteError(
                  500,
                  'internal',
                  error instanceof Error ? error.message : String(error),
                )
          // The complete failure reaches the log only, and only scrubbed: the
          // response carries the fixed text for `failure.code`.
          this.#options.logger.warn(
            `dsh-link: remote ${webAction} failed (${failure.code}): ${scrubSecrets(failure.message)}`,
          )
          return json(
            {
              ok: false,
              action: webAction,
              error: { code: failure.code, message: publicMessage(failure.code, failure.status) },
            },
            failure.status,
          )
        }
      },
    })
    return [
      define(ROUTES.status, () => bridge.status(), 'status'),
      define(ROUTES.bind, () => bridge.bind(), 'bind'),
      define(ROUTES.unbind, () => bridge.unbind(), 'unbind'),
      define(ROUTES.revokeAllDevices, () => bridge.revokeAllDevices(), 'revokeAllDevices'),
      define(ROUTES.probe, () => bridge.probe(), 'probe'),
    ]
  }

  async #release(): Promise<void> {
    const disposers = this.#disposers
    this.#disposers = []
    this.#registered = false
    for (const dispose of disposers.reverse()) {
      try {
        await dispose()
      } catch (error) {
        this.#options.logger.debug('dsh-link: dropping a Fetch route failed', error)
      }
    }
  }

  async #install(): Promise<boolean> {
    // A refresh queued before disposal must not mount anything after it: the
    // registrations would outlive the plugin and leak into the next Connection.
    if (this.#disposed) return false
    const connection = this.#options.ctx.get('connection')
    if (!isConnectionHost(connection)) {
      await this.#release()
      this.#options.logger.debug('dsh-link: connection service is unavailable; remote routes stay unmounted')
      return false
    }
    // Always tear down first: a row reload can drop the registrations without
    // replacing the service instance, so re-registering blindly would throw.
    await this.#release()
    if (this.#disposed) return false
    const mounted: Array<() => Promise<void>> = []
    try {
      for (const route of this.#routes()) mounted.push(connection.fetch.register(route))
    } catch (error) {
      for (const dispose of mounted.reverse()) await dispose().catch(() => undefined)
      this.#options.logger.warn('dsh-link: registering the Remote Fetch routes failed', error)
      return false
    }
    this.#disposers = mounted
    this.#registered = true
    this.#revision += 1
    this.#options.logger.debug(`dsh-link: registered 5 Remote Fetch routes (revision ${this.#revision})`)
    return true
  }

  /**
   * Rebuild every route, serialized so two callers cannot interleave a teardown with
   * a registration. Called once at activation, after every `edit()` (§13.3) and from
   * the 30 s watchdog tick. A refresh requested after {@link dispose} is a no-op.
   */
  refresh(): Promise<boolean> {
    if (this.#disposed) return Promise.resolve(false)
    const next = this.#queue.then(
      () => this.#install(),
      () => this.#install(),
    )
    this.#queue = next.catch(() => undefined)
    return next
  }

  /**
   * Remove the routes (plugin teardown).
   *
   * The flag is set first so a refresh already queued — or the watchdog firing
   * during teardown — cannot register anything after this point; the release then
   * runs through the same queue as `refresh()`, so an in-flight install cannot
   * finish by mounting routes nobody will ever dispose.
   */
  dispose(): Promise<void> {
    this.#disposed = true
    const next = this.#queue.then(
      () => this.#release(),
      () => this.#release(),
    )
    this.#queue = next.catch(() => undefined)
    return next
  }
}
