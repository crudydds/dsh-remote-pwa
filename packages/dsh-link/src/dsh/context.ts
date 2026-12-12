/**
 * Structural view of the DSH 0.2.3-alpha.4 APIs the adapter touches.
 *
 * `dsh-link` deliberately imports **no** `@deepseek-ai/*` package. A plugin
 * installed outside the DSH repository cannot share the Host's Cordis instance
 * (a second copy of `@deepseek-ai/cordis` would break service identity), so the
 * adapter meets DSH through the documented service shapes and is verified by
 * `scripts/rig/run-t7.sh` against the real 0.2.3-alpha.4 build.
 *
 * Every interface below is transcribed from the 0.2.3-alpha.4 sources:
 * `dsh-config-editor/src/index.ts` (entries/edit), `dsh-credentials/src/index.ts`
 * (modifyRecord), `dsh-client-connection/src/rpc.ts` (ConnectionFetchRoute) and
 * `dsh-host-webserver/src/index.ts` (WebRoute/host facts).
 */

/** One loader entry as `configEditor.entries()` returns it. */
export interface ConfigEntryLike {
  readonly options: {
    readonly id?: string
    readonly name?: string
    readonly config?: unknown
  }
}

/** `ctx.configEditor` (dsh-config-editor). */
export interface ConfigEditorLike {
  entries(): readonly ConfigEntryLike[]
  /**
   * Whole-row replacement: `change` must return the complete next config.
   * Resolves after the Loader reconciled; rejects when the row schema refuses
   * the write or the row fails to start, in which case DSH restores the file.
   */
  edit(
    entry: ConfigEntryLike,
    change: (
      current: Record<string, unknown>,
      inherited: Record<string, unknown>,
    ) => Record<string, unknown>,
  ): Promise<void>
}

/** `ctx.get('webStartup')` — the launch parameters behind every `!!js` row value. */
export interface WebStartupLike {
  readonly host?: string
  readonly port?: number
  readonly tls?: { readonly certFile?: string; readonly keyFile?: string } | null
  readonly publicUrl?: string
  readonly trustedHosts?: readonly string[]
}

/** One stored credential record (only the grant shape matters here). */
export interface CredentialRecordLike {
  readonly kind: string
  readonly payload?: unknown
}

export type CredentialMutator = (
  current: CredentialRecordLike | undefined,
) => Promise<CredentialRecordLike | undefined> | CredentialRecordLike | undefined

/** `ctx.get('credentials')` (dsh-credentials). */
export interface CredentialsLike {
  modifyRecord(
    key: string,
    mutate: CredentialMutator,
  ): Promise<CredentialRecordLike | undefined>
}

/** One exact Fetch route on the shared `/api` channel (dsh-client-connection). */
export interface FetchRouteLike {
  readonly path: string
  readonly methods: readonly ('GET' | 'POST' | 'HEAD')[]
  readonly requestBody: 'buffered' | 'streaming'
  readonly fetch: (request: Request) => Promise<Response>
}

/** `ctx.get('connection')` — only the exact-Fetch-route registry is used. */
export interface ConnectionHostLike {
  readonly fetch: { register(route: FetchRouteLike): () => Promise<void> }
}

export type LogFn = (message: string, ...args: readonly unknown[]) => void

/** `ctx.logger` (Cordis logger). */
export interface LogSinkLike {
  debug: LogFn
  info: LogFn
  warn: LogFn
  error: LogFn
}

/** The subset of the Cordis plugin context the Host half reads. */
export interface PluginContextLike {
  /** Lazy service read; unlike `ctx.<key>` it never demands the service be injected. */
  get(key: string): unknown
  readonly logger: LogSinkLike
}

/** One entry contributed to `webserver/entry-url` (`dsh-host-webserver/src/index.ts:33`). */
export interface WebEntryUrlLike {
  readonly label: string
  readonly url: string
  readonly open: boolean
}

/** `ctx.get('webServer')` — only the advertised origin and the event target are used. */
export interface WebServerLike {
  getOrigin?(): string
}

/** `ctx.get('webApp')` (`dsh-web-app/src/index.ts:36`). */
export interface WebAppLike {
  getAdvertisedUrl(): string
}

/**
 * `ctx.get('remoteConnection')` — the owner-side launch URL (§16.0).
 *
 * `loginUrl()` is an `@Remote` + `requireOwner()` API that returns the advertised
 * URL carrying the process launch token; it throws when token login is disabled.
 */
export interface RemoteConnectionLike {
  loginUrl?(): string | Promise<string>
}

/**
 * The Cordis event API used to reach `webserver/entry-url`, docs/CONTRACTS.md §16.3.
 *
 * Both members are optional: the event is a *collecting* event (listeners push
 * entries), so a composition that has no such event must fall back to
 * `remoteConnection.loginUrl()` instead of failing activation.
 */
export interface EventContextLike {
  on?(name: string, listener: (...args: unknown[]) => void): (() => void) | void
  emit?(thisArg: unknown, name: string, ...args: unknown[]): void
}

/** A teardown handed back by `ctx.effect`; Cordis settles it during disposal. */
export type EffectTeardown = () => void | Promise<unknown>

/**
 * The Cordis lifecycle methods the Host half uses.
 *
 * `ctx.interval` is *not* part of this interface: Cordis proxies service reads on the
 * context and throws `cannot get property "timer" without inject` for anything not
 * injected, which the rig hit. The timer service is therefore read through
 * `ctx.get('timer')` like every other lazily used service.
 */
export interface LifecycleContextLike {
  effect(execute: () => EffectTeardown | void, label?: string): () => Promise<void>
}

/** Everything `apply(ctx, config)` touches. */
export type HostContextLike = PluginContextLike & LifecycleContextLike & EventContextLike
