import * as acmeSdk from 'acme-client'
import { hostname } from 'node:os'
import { PluginConfigSchema, type Logger, type PluginConfig, type ProbeResult } from '@dsh-link/shared'
import {
  HostCertificateManager,
  HostOrchestrator,
  LocalCertificateManager,
  createRegistrationClient,
  type AcmeModule,
  type FetchInitLike,
  type FetchResponseLike,
  type PluginStatusSnapshot,
} from './core/index.js'
import { isRegistrationError } from './ports/registration-client.js'
import type { CodeDisplay, HostCodePresentation } from './ports/code-display.js'
import { createClock } from './dsh/clock.js'
import type { HostContextLike } from './dsh/context.js'
import { LaunchTokenSource } from './dsh/bootstrap-token.js'
import { DshConfigAdapter } from './dsh/dsh-adapter.js'
import { createLogger } from './dsh/logger.js'
import { OsNetworkSource } from './dsh/network.js'
import { scrubSecrets } from './dsh/redact.js'
import { RemoteRouter, RemoteRouteError, type RemoteBridge } from './dsh/remote.js'
import { createStateStore } from './dsh/state-store.js'

/**
 * Host half of the `dsh-link` plugin, docs/CONTRACTS.md §5/§6/§13.
 *
 * ```
 * apply(ctx, config)
 *   ├─ state directory + registration client + ACME client
 *   ├─ DshAdapter over ctx.configEditor / ctx.credentials
 *   ├─ HostOrchestrator (state machine, address monitor, heartbeat, ACME)
 *   ├─ five Remote Fetch routes on ctx.connection (§13.2, self-healing §13.3)
 *   └─ ctx.effect: restore → run loops → teardown
 * ```
 *
 * Nothing here imports `@deepseek-ai/*`. `configEditor`/`credentials` are injected
 * because they are stable, while `connection`, `webServer` and `webStartup` are read
 * lazily through `ctx.get()`: the plugin rewrites the rows that own them, and an
 * injection would restart this plugin on every listener change (§13.3).
 */

/** Reported to the service as `clientVersion`; kept in step with `package.json`. */
export const PLUGIN_VERSION = '0.1.0'

/** Service dependencies. `connection`/`webServer`/`webStartup` are deliberately not injected. */
export const inject = ['configEditor', 'credentials']

/** Validated by Cordis through the Standard Schema interface zod 4 implements. */
export const Config = PluginConfigSchema

export const name = 'dsh-link'

/** Route watchdog interval (§13.3: rebuild after every edit plus every 30 s). */
export const ROUTE_WATCHDOG_MS = 30_000

/** `fetch` adapter for the registration client (Node's global fetch). */
function hostFetch(url: string, init?: FetchInitLike): Promise<FetchResponseLike> {
  return globalThis.fetch(url, init as RequestInit) as unknown as Promise<FetchResponseLike>
}

/** The card reads the host code from `status()`; this port only records the transition. */
class LoggingCodeDisplay implements CodeDisplay {
  readonly #logger: Logger

  constructor(logger: Logger) {
    this.#logger = logger
  }

  showHostCode(presentation: HostCodePresentation): void {
    this.#logger.info(
      `dsh-link: host code ${presentation.hostCode} — open ${presentation.verificationUri} ` +
        `(expires ${presentation.expiresAt})`,
    )
  }

  clearHostCode(): void {
    // The snapshot drops the presentation; nothing else is held.
  }
}

/**
 * Turn a port failure into a status the card can render.
 *
 * The message is log-only: `remote.ts` answers the fixed text for the code (§13.2),
 * so this message never reaches the HTTP body. It is still scrubbed here, because
 * the failing call is the one that carries a device token or a registration URL and
 * the logger is the only place the detail survives.
 */
function routeError(action: string, error: unknown): Error {
  if (error instanceof RemoteRouteError) {
    return new RemoteRouteError(error.status, error.code, scrubSecrets(error.message))
  }
  if (isRegistrationError(error)) {
    return new RemoteRouteError(502, `registration_${error.kind}`, scrubSecrets(error.message))
  }
  const detail = error instanceof Error ? error.message : String(error)
  return new RemoteRouteError(500, 'internal', `${action}: ${scrubSecrets(detail)}`)
}

/** The `cordis-plugin-timer` service slice used by the watchdog. */
interface TimerServiceLike {
  interval(callback: () => void, delayMs: number): () => void
}

/**
 * Schedule a repeating callback through `ctx.get('timer')`.
 *
 * Deliberately not `ctx.interval`: reading a service property on the context throws
 * without an `inject`, and this plugin must not inject `timer` (the rig showed the
 * failure). A composition without the timer row falls back to `setInterval`.
 */
function schedule(ctx: HostContextLike, run: () => void, delayMs: number): () => void {
  const timer = ctx.get('timer') as TimerServiceLike | undefined
  if (timer !== undefined && typeof timer.interval === 'function') return timer.interval(run, delayMs)
  const handle = globalThis.setInterval(run, delayMs)
  return () => {
    globalThis.clearInterval(handle)
  }
}

/**
 * Mount the plugin.
 *
 * @param ctx - Host context (Cordis context narrowed to the documented methods).
 * @param rawConfig - Row config, already validated by Cordis against {@link Config}.
 */
export async function apply(ctx: HostContextLike, rawConfig: PluginConfig): Promise<void> {
  const config = PluginConfigSchema.parse(rawConfig)
  const logger = createLogger(ctx.logger)
  const clock = createClock()
  const store = createStateStore()
  await store.ensureRoot()

  const registration = createRegistrationClient({
    server: config.server,
    fetch: hostFetch,
    clock,
    logger,
    getDeviceToken: () => store.deviceToken,
    clientVersion: PLUGIN_VERSION,
  })

  let router: RemoteRouter | null = null
  const dsh = new DshConfigAdapter({
    ctx,
    logger,
    onApplied: (row) => {
      logger.debug(`dsh-link: ${row} reloaded; rebuilding the Remote routes`)
      void router?.refresh()
    },
  })

  // §16.3: the launch token is memory-only and captured from the DSH event, with
  // `remoteConnection.loginUrl()` as the availability fallback (bootstrap-token.ts).
  // The callback fires only on a *change*, which is exactly the relay trigger.
  const launchToken = new LaunchTokenSource({
    ctx,
    logger,
    onTokenChange: (token) => {
      void orchestrator.setLaunchToken(token).catch((error: unknown) => {
        logger.debug('dsh-link: adopting the captured launch token failed', error)
      })
    },
  })

  const orchestrator = new HostOrchestrator({
    config,
    store,
    registration,
    dsh,
    network: new OsNetworkSource(),
    acme: new HostCertificateManager({
      acme: acmeSdk as unknown as AcmeModule,
      store,
      registration,
      clock,
      logger,
      renewBeforeDays: config.renewBeforeDays,
    }),
    // §15.4: the local private CA is the default path — no ACME account, no
    // DNS-01 challenge, no DNS provider credentials.
    localCa: new LocalCertificateManager({
      store,
      registration,
      now: () => clock.now(),
      logger,
      renewBeforeDays: config.renewBeforeDays,
    }),
    codeDisplay: new LoggingCodeDisplay(logger),
    clock,
    logger,
    // §16.3: the orchestrator renders the card link and relays the ciphertext.
    launchToken: { token: () => launchToken.token, refresh: () => launchToken.refresh() },
    version: PLUGIN_VERSION,
    hostName: hostname(),
  })

  const snapshot = async (run: () => Promise<PluginStatusSnapshot>): Promise<unknown> => {
    try {
      return await run()
    } catch (error) {
      throw routeError('dsh-link', error)
    }
  }

  const bridge: RemoteBridge = {
    status: async () => orchestrator.status(),
    bind: () => snapshot(() => orchestrator.bind()),
    unbind: () => snapshot(() => orchestrator.unbind()),
    revokeAllDevices: async () => {
      const result = await snapshot(() => orchestrator.revokeAllDevices())
      // §13.4: an unchanged remote-connection row is not reloaded by DSH, so the
      // rotated secret only takes effect after a restart; say so in the response.
      return { ...(result as PluginStatusSnapshot), restartRequired: !dsh.lastRevocationReloadApplied }
    },
    probe: async (): Promise<ProbeResult> => {
      if (!orchestrator.status().bound) {
        throw new RemoteRouteError(409, 'not_bound', 'dsh-link: the host is not bound yet')
      }
      try {
        return await orchestrator.probe()
      } catch (error) {
        throw routeError('probe', error)
      }
    },
  }

  router = new RemoteRouter({ ctx, bridge, logger })
  await router.refresh()

  // §16.3: subscribe before restore/report runs, so a token that DSH announces at
  // startup is adopted before the first relay attempt.
  ctx.effect(
    () => {
      launchToken.start()
      void launchToken.refresh().catch((error: unknown) => {
        logger.debug('dsh-link: reading the DSH launch token failed', error)
      })
      return () => launchToken.stop()
    },
    'dsh-link: launch token',
  )

  // Restore, then run every background loop until teardown. Deliberately not awaited:
  // a slow registration service must not block the Host's boot.
  ctx.effect(() => {
    const controller = new AbortController()
    void (async () => {
      try {
        await orchestrator.restore()
      } catch (error) {
        logger.error('dsh-link: restoring the host state failed', error)
      }
      await orchestrator.run(controller.signal)
    })().catch((error: unknown) => {
      if (!controller.signal.aborted) logger.error('dsh-link: background loops stopped', error)
    })
    return () => {
      controller.abort()
    }
  }, 'dsh-link: host lifecycle')

  ctx.effect(
    () =>
      schedule(
        ctx,
        () => {
          void router?.refresh().catch((error: unknown) => {
            logger.warn('dsh-link: rebuilding the Remote routes failed', error)
          })
        },
        ROUTE_WATCHDOG_MS,
      ),
    'dsh-link: remote route watchdog',
  )

  ctx.effect(
    () => async () => {
      // Drop the reference *before* awaiting disposal: `onApplied` and the watchdog
      // read `router` through a closure, so a row write or a tick that lands during
      // teardown must see `null` instead of queueing a rebuild on a disposed router.
      const current = router
      router = null
      await current?.dispose()
    },
    'dsh-link: remote routes',
  )
}
