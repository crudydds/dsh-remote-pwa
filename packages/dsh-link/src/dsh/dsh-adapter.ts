import { randomBytes } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import type { ListenerConfig, Logger } from '@dsh-link/shared'
import {
  LISTENER_ROW_IDS,
  isJsExprNode,
  planListenerConfig,
  type JsExprValueTable,
  type ListenerRowConfigs,
  type ListenerRowId,
  type RowConfig,
} from '../core/config-plan.js'
import type {
  ConfigEditorLike,
  ConfigEntryLike,
  CredentialRecordLike,
  CredentialsLike,
  PluginContextLike,
  WebStartupLike,
} from './context.js'

/**
 * `DshAdapter` over `ctx.configEditor` and `ctx.credentials`, docs/CONTRACTS.md §4.
 *
 * The three listener rows are written as **whole rows** through
 * `configEditor.edit()` (docs/spikes/config-editor.md): `change` must return the
 * complete config or the row schema rejects the write and drops untouched keys.
 * `planListenerConfig` owns that merge and the `!!js` handling; this module only
 * reads the rows, resolves the values behind their `!!js` expressions from
 * `ctx.get('webStartup')`, and turns the plan into `edit()` calls.
 */

/** Credential record rotated by method II (`dsh-client-remote-connection/src/remote-auth.ts`). */
export const REMOTE_BROWSER_SESSION_KEY = 'client-remote-connection/browser-session'

/** Row name of the plugin that issues the remote browser cookies (§13.5: match by name, never id). */
export const REMOTE_CONNECTION_PLUGIN = '@deepseek-ai/dsh-client-remote-connection'

/**
 * The signing-key length `readSecret()` requires:
 * `dsh-client-remote-connection/src/remote-auth.ts:22` (`SECRET_BYTES = 32`).
 */
export const REMOTE_SESSION_SECRET_BYTES = 32

/**
 * Mirror of `decodeBase64Url()` from `dsh-client-remote-connection/src/base64.ts`:
 * canonical URL-safe alphabet only, no padding, no trailing bits. The Remote plugin
 * rejects anything this refuses, so a record that fails here is unusable as a
 * signing key no matter how healthy it looks.
 */
function decodeBase64Url(value: string): Buffer | undefined {
  if (!/^[A-Za-z0-9_-]+$/u.test(value) || value.length % 4 === 1) return undefined
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  const bytes = Buffer.from(value.replaceAll('-', '+').replaceAll('_', '/') + padding, 'base64')
  const canonical = bytes.toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
  return canonical === value ? bytes : undefined
}

/**
 * Whether one stored record is exactly the shape the Remote plugin accepts as its
 * browser-session secret — a field-by-field transcription of `readSecret()`
 * (`dsh-client-remote-connection/src/remote-auth.ts:40-57`):
 *
 * - `kind === 'grant'` (`:42`);
 * - `payload` is a plain object whose `version` is `1` (`:43`) and which has
 *   **exactly two** keys, `version` and `secret` (`:43`, `Object.keys(...).length !== 2`);
 * - `payload.secret` is a string (`:44`) that decodes as canonical base64url to
 *   exactly {@link REMOTE_SESSION_SECRET_BYTES} bytes (`:50-57`).
 *
 * @param record - record read back from `credentials.modifyRecord`.
 * @param expected - optional secret to also compare for equality.
 */
export function isBrowserSessionSecretRecord(
  record: CredentialRecordLike | undefined,
  expected?: string,
): boolean {
  if (record === undefined) return false
  if (record.kind !== 'grant') return false
  const payload = record.payload
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) return false
  if (Object.keys(payload).length !== 2) return false
  const { version, secret } = payload as { version?: unknown; secret?: unknown }
  if (version !== 1 || typeof secret !== 'string') return false
  const bytes = decodeBase64Url(secret)
  if (bytes === undefined || bytes.byteLength !== REMOTE_SESSION_SECRET_BYTES) return false
  return expected === undefined || secret === expected
}

/** One `!!js` expression and the value the Host actually launched with. */
export interface StartupExpressionValue {
  readonly resolved: boolean
  readonly value: unknown
}

/**
 * Evaluate the `ctx.webStartup.*` expressions the shipped rows use.
 *
 * Only the six documented expressions exist (`host`, `port`, `tls`, `publicUrl`,
 * `openBrowser`, `trustedHosts`); anything else stays unresolved so the core's own
 * `unresolved-js-expr` warning is surfaced instead of a guessed value.
 */
export function evaluateStartupExpression(
  source: string,
  startup: WebStartupLike | undefined,
): StartupExpressionValue {
  if (startup === undefined) return { resolved: false, value: undefined }
  if (/webStartup\.trustedHosts\b/u.test(source)) {
    return { resolved: true, value: [...(startup.trustedHosts ?? [])] }
  }
  if (/webStartup\.tls\b/u.test(source)) {
    const tls = startup.tls ?? null
    return {
      resolved: true,
      value:
        tls === null
          ? null
          : {
              ...(tls.certFile === undefined ? {} : { certFile: tls.certFile }),
              ...(tls.keyFile === undefined ? {} : { keyFile: tls.keyFile }),
            },
    }
  }
  if (/webStartup\.publicUrl\b/u.test(source)) return { resolved: true, value: startup.publicUrl }
  if (/webStartup\.host\b/u.test(source)) return { resolved: true, value: startup.host }
  if (/webStartup\.port\b/u.test(source)) return { resolved: true, value: startup.port }
  if (/webStartup\.openBrowser\b/u.test(source)) return { resolved: false, value: undefined }
  return { resolved: false, value: undefined }
}

/** Resolve one row value: a literal stays as-is, a `!!js` node is evaluated. */
function resolveValue(value: unknown, startup: WebStartupLike | undefined): unknown {
  if (!isJsExprNode(value)) return value
  const evaluated = evaluateStartupExpression(value.__jsExpr, startup)
  return evaluated.resolved ? evaluated.value : undefined
}

/** Evaluated values for every `!!js` node of the three rows, keyed by expression source. */
export function jsExprValueTable(
  rows: readonly RowConfig[],
  startup: WebStartupLike | undefined,
): JsExprValueTable {
  const table: Record<string, unknown> = {}
  for (const row of rows) {
    for (const value of Object.values(row)) {
      if (!isJsExprNode(value)) continue
      const evaluated = evaluateStartupExpression(value.__jsExpr, startup)
      if (evaluated.resolved) table[value.__jsExpr] = evaluated.value
    }
  }
  return table
}

function rowConfig(entry: ConfigEntryLike): RowConfig {
  const config = entry.options.config
  return typeof config === 'object' && config !== null && !Array.isArray(config)
    ? (config as RowConfig)
    : {}
}

/** The three listener rows, addressed by their plain config-editor ids. */
export function listenerRowConfigs(
  entries: readonly ConfigEntryLike[],
): { readonly entries: Readonly<Record<ListenerRowId, ConfigEntryLike>>; readonly rows: ListenerRowConfigs } {
  const found = {} as Record<ListenerRowId, ConfigEntryLike>
  for (const id of LISTENER_ROW_IDS) {
    const entry = entries.find((candidate) => candidate.options.id === id)
    if (entry === undefined) {
      throw new Error(
        `dsh-link: the DSH profile has no "${id}" row; the listener cannot be read or rewritten`,
      )
    }
    found[id] = entry
  }
  return { entries: found, rows: readRows(found) }
}

function readRows(entries: Readonly<Record<ListenerRowId, ConfigEntryLike>>): ListenerRowConfigs {
  return {
    webserver: rowConfig(entries.webserver),
    'web-runtime': rowConfig(entries['web-runtime']),
    connection: rowConfig(entries.connection),
  }
}

/** The very few listener facts the plugin needs, read from rows plus `webStartup`. */
export function listenerConfigFrom(
  rows: ListenerRowConfigs,
  startup: WebStartupLike | undefined,
): ListenerConfig {
  const host = resolveValue(rows.webserver.host, startup)
  const port = resolveValue(rows.webserver.port, startup)
  if (typeof host !== 'string' || host === '') {
    throw new Error(
      'dsh-link: cannot resolve webserver.host; run DSH with --host or write a literal host into the row',
    )
  }
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(
      'dsh-link: cannot resolve webserver.port; run DSH with --port or write a literal port into the row',
    )
  }
  const tls = resolveValue(rows.webserver.tls, startup)
  const tlsRecord =
    typeof tls === 'object' && tls !== null ? (tls as { certFile?: unknown; keyFile?: unknown }) : null
  const publicUrl = resolveValue(rows['web-runtime'].publicUrl, startup)
  const trusted = resolveValue(rows.connection.trustedHosts, startup)
  return {
    host,
    port,
    ...(typeof tlsRecord?.certFile === 'string' ? { certFile: tlsRecord.certFile } : {}),
    ...(typeof tlsRecord?.keyFile === 'string' ? { keyFile: tlsRecord.keyFile } : {}),
    ...(typeof publicUrl === 'string' && publicUrl !== '' ? { publicUrl } : {}),
    trustedHosts: Array.isArray(trusted)
      ? trusted.filter((value): value is string => typeof value === 'string')
      : [],
  }
}

export interface DshConfigAdapterOptions {
  /** The plugin context; every DSH service is read lazily through `get()` (§13.3). */
  readonly ctx: PluginContextLike
  readonly logger: Logger
  /** Called after every row write so the Fetch routes can be rebuilt (§13.3). */
  readonly onApplied?: (row: ListenerRowId) => void
}

/** `DshAdapter` implementation over the config editor and the credential store. */
export class DshConfigAdapter {
  readonly #options: DshConfigAdapterOptions
  /** `false` when the last `revokeAllRemoteSessions()` could not reload the owning row (§13.4). */
  #revocationReloadApplied = false

  constructor(options: DshConfigAdapterOptions) {
    this.#options = options
  }

  get lastRevocationReloadApplied(): boolean {
    return this.#revocationReloadApplied
  }

  /** The three rows exactly as the editor reports them now. */
  #editor(): { editor: ConfigEditorLike; rows: ListenerRowConfigs; entries: Record<ListenerRowId, ConfigEntryLike> } {
    const editor = this.#options.ctx.get('configEditor') as ConfigEditorLike | undefined
    if (editor === undefined || typeof editor.edit !== 'function') {
      throw new Error('dsh-link: ctx.configEditor is unavailable; the listener cannot be rewritten')
    }
    const { entries, rows } = listenerRowConfigs(editor.entries())
    return { editor, rows, entries: { ...entries } }
  }

  #startup(): WebStartupLike | undefined {
    return this.#options.ctx.get('webStartup') as WebStartupLike | undefined
  }

  async readListenerConfig(): Promise<ListenerConfig> {
    const { rows } = this.#editor()
    return listenerConfigFrom(rows, this.#startup())
  }

  /**
   * Write only the rows that actually change.
   *
   * Order matters (docs/spikes/config-editor.md): `webserver` moves the listener and
   * `web-runtime`/`connection` follow ~0.3 s later, so the plan is produced once and
   * applied row by row. Every `edit()` reloads the owning row, which is why
   * `onApplied` runs between them: the Fetch routes live on the Connection instance
   * and must be rebuilt after each reload (§13.3).
   */
  async applyListenerConfig(next: ListenerConfig): Promise<void> {
    const { editor, rows } = this.#editor()
    // §13.3/§13.5: `trustedHosts` is passed explicitly — the orchestrator already merged
    // the current list with the host FQDN, and the default would add the bare IP literal.
    const plan = planListenerConfig({
      next,
      current: rows,
      jsExprValues: jsExprValueTable(Object.values(rows), this.#startup()),
      trustedHostNames: next.trustedHosts,
    })
    for (const warning of plan.warnings) {
      this.#options.logger.warn(`dsh-link: listener plan warning (${warning.code})`, warning.message)
    }
    for (const row of LISTENER_ROW_IDS) {
      const desired = plan.rows[row]
      if (isDeepStrictEqual(desired, rows[row])) {
        this.#options.logger.debug(`dsh-link: ${row} row is already up to date`)
        continue
      }
      // Re-read the entry: the previous edit() reconciled the Loader and replaced the
      // entry objects, so a cached reference could be stale.
      const current = listenerRowConfigs(editor.entries()).entries[row]
      await editor.edit(current, () => desired)
      this.#options.logger.info(`dsh-link: rewrote the ${row} row`)
      this.#options.onApplied?.(row)
    }
  }

  /**
   * Method II — revoke every remote browser session, docs/CONTRACTS.md §10 / §13.4.
   *
   * Every remote cookie is signed with one HMAC secret stored as a single credential
   * record, so rotating that secret invalidates all of them at once. The running
   * Remote plugin holds the old secret in memory, so the owning row is reloaded
   * afterwards; when the reload does not happen (DSH reconciles an unchanged config
   * as a no-op) `lastRevocationReloadApplied` stays `false` and the card tells the
   * user to restart DSH.
   */
  async revokeAllRemoteSessions(): Promise<void> {
    const credentials = this.#options.ctx.get('credentials') as CredentialsLike | undefined
    if (credentials === undefined || typeof credentials.modifyRecord !== 'function') {
      throw new Error('dsh-link: ctx.credentials is unavailable; remote sessions cannot be revoked')
    }
    const secret = randomBytes(REMOTE_SESSION_SECRET_BYTES).toString('base64url')
    await credentials.modifyRecord(REMOTE_BROWSER_SESSION_KEY, async () => ({
      kind: 'grant',
      payload: { version: 1, secret },
    }))
    // Read the committed record back through the same seam instead of trusting the
    // write's return value: `modifyRecord` resolves the record *after* the write
    // (`dsh-credentials/src/index.ts:281-284`), and declining with `undefined`
    // makes that a pure read. The Remote plugin validates this same shape on every
    // boot, so a record that fails `isBrowserSessionSecretRecord` here would leave
    // every remote session unauthenticatable rather than revoked.
    const readBack = await credentials.modifyRecord(REMOTE_BROWSER_SESSION_KEY, async () => undefined)
    if (!isBrowserSessionSecretRecord(readBack, secret)) {
      throw new Error(
        'dsh-link: the credential store did not keep the rotated remote-session secret; revoke failed',
      )
    }
    this.#options.logger.info('dsh-link: rotated the remote browser-session secret')

    const editor = this.#options.ctx.get('configEditor') as ConfigEditorLike | undefined
    const entry = editor?.entries().find((candidate) => candidate.options.name === REMOTE_CONNECTION_PLUGIN)
    if (editor === undefined || entry === undefined) {
      this.#revocationReloadApplied = false
      return
    }
    const before = this.#options.ctx.get('remoteConnection')
    try {
      // §13.4: a self-edit is the only reload trigger the contract allows here.
      await editor.edit(entry, (current) => current)
    } catch (error) {
      this.#options.logger.warn('dsh-link: reloading the remote-connection row failed', error)
    }
    this.#revocationReloadApplied = before !== undefined && this.#options.ctx.get('remoteConnection') !== before
    if (!this.#revocationReloadApplied) {
      this.#options.logger.warn(
        'dsh-link: the remote-connection row was not reloaded; existing remote cookies stay valid until DSH restarts',
      )
    }
  }
}
