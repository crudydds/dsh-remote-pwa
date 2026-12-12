import type { ListenerConfig } from '@dsh-link/shared'

/**
 * Configuration change plan — the pure half of the `configEditor` rewrite
 * (docs/ARCHITECTURE.md §3.C.4, docs/spikes/config-editor.md).
 *
 * The spike established three facts this module is built around:
 *
 * 1. `ctx.configEditor.edit(entry, change)` replaces the **whole row**: `change` must
 *    return a complete config object, otherwise untouched keys are lost and the row
 *    is rejected by its schema. Hence `mergeRowConfig` keeps every other key.
 * 2. `!!js` values arrive as `{ __jsExpr: '<source>' }` objects and must not be
 *    spread or turned into arrays. Their real value comes from `ctx.get('webStartup')`
 *    (the spike's `flagHosts` example); the caller passes those evaluated values in a
 *    table keyed by the expression source.
 * 3. Writing a literal over a `!!js` key freezes that key: the matching startup flag
 *    (`--host`, `--port`, `--tls-cert`, `--trusted-host`, …) stops having any effect.
 *    That is sometimes unavoidable, so every literal write over an expression emits a
 *    `frozen-startup-args` warning instead of failing.
 *
 * This module is pure: no I/O, no timers, no DSH API. `dsh-link/src/dsh` turns the
 * produced row objects into `edit()` calls.
 */

/** A `!!js` node as it appears in `configEditor.entries()[].current`. */
export interface JsExprNode {
  readonly __jsExpr: string
}

export function isJsExprNode(value: unknown): value is JsExprNode {
  if (typeof value !== 'object' || value === null) return false
  const keys = Object.keys(value)
  return (
    keys.length === 1 &&
    keys[0] === '__jsExpr' &&
    typeof (value as { __jsExpr?: unknown }).__jsExpr === 'string'
  )
}

/** Build a `!!js` node (the editor maps a single-key `__jsExpr` object back to `!!js`). */
export function jsExpr(expression: string): JsExprNode {
  return { __jsExpr: expression }
}

/** One full config row, as read from / written to the DSH config editor. */
export type RowConfig = Record<string, unknown>

export type ConfigPlanWarningCode =
  /** A literal replaced a `!!js` value: the matching startup flag no longer applies. */
  | 'frozen-startup-args'
  /** A `!!js` value was needed but the caller's evaluation table has no entry for it. */
  | 'unresolved-js-expr'
  /** A key that the row schema requires is missing from the merged row. */
  | 'missing-key'
  /** `certFile` / `keyFile` is not absolute; the editor rolls the write back. */
  | 'non-absolute-path'

export interface ConfigPlanWarning {
  readonly code: ConfigPlanWarningCode
  readonly row: string
  readonly key?: string
  readonly message: string
}

/** Expression source → evaluated value, e.g. `{ 'ctx.webStartup.trustedHosts': [...] }`. */
export type JsExprValueTable = Readonly<Record<string, unknown>>

export interface MergeRowConfigOptions {
  /** Row id, used in warnings (`webserver`, `web-runtime`, `connection`). */
  readonly row?: string
  /** Evaluated `!!js` values, keyed by the expression source. */
  readonly jsExprValues?: JsExprValueTable
  /** Keys whose `!!js` value must be resolved (they are needed, not just preserved). */
  readonly resolveKeys?: readonly string[]
  /** Keys the row schema requires; a missing one triggers `missing-key`. */
  readonly requiredKeys?: readonly string[]
  readonly onWarning?: (warning: ConfigPlanWarning) => void
}

/**
 * Merge `patch` into a complete copy of `current`.
 *
 * - Other keys of `current` are preserved (whole-row replacement semantics).
 * - `!!js` values listed in `resolveKeys` are replaced by the matching
 *   `jsExprValues` entry; an entry that is missing keeps the expression (never a
 *   half-evaluated value) and emits `unresolved-js-expr`.
 * - Writing a literal over a `!!js` value emits `frozen-startup-args`.
 * - `undefined` patch values are skipped, so a caller can pass optional fields.
 */
export function mergeRowConfig(
  current: RowConfig,
  patch: RowConfig,
  options: MergeRowConfigOptions = {},
): RowConfig {
  const row = options.row ?? ''
  const warn = (warning: ConfigPlanWarning): void => options.onWarning?.(warning)
  const merged: RowConfig = { ...current }

  for (const key of options.resolveKeys ?? []) {
    const value = merged[key]
    if (!isJsExprNode(value)) continue
    const table = options.jsExprValues ?? {}
    if (Object.hasOwn(table, value.__jsExpr)) {
      merged[key] = table[value.__jsExpr]
    } else {
      warn({
        code: 'unresolved-js-expr',
        row,
        key,
        message:
          `row "${row}" key "${key}" is !!js (${value.__jsExpr}) and no evaluated value was ` +
          'provided; the expression is preserved unchanged (pass it from ctx.get("webStartup"))',
      })
    }
  }

  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue
    const previous = current[key]
    if (isJsExprNode(previous)) {
      warn({
        code: 'frozen-startup-args',
        row,
        key,
        message:
          `row "${row}" key "${key}" was !!js (${previous.__jsExpr}) and is about to be ` +
          'written as a literal; the matching startup parameter stops applying to this row',
      })
    }
    merged[key] = value
  }

  for (const key of options.requiredKeys ?? []) {
    if (!(key in merged)) {
      warn({
        code: 'missing-key',
        row,
        key,
        message:
          `row "${row}" is missing required key "${key}"; writing the row as-is will be ` +
          'rejected by the entry schema (the read may be incomplete)',
      })
    }
  }

  return merged
}

/* ------------------------------------------------------------------ *
 * Three-row listener plan
 * ------------------------------------------------------------------ */

/** Config-editor entry ids from docs/spikes/config-editor.md. */
export const LISTENER_ROW_IDS = ['webserver', 'web-runtime', 'connection'] as const

export type ListenerRowId = (typeof LISTENER_ROW_IDS)[number]

export interface ListenerRowConfigs {
  readonly webserver: RowConfig
  readonly 'web-runtime': RowConfig
  readonly connection: RowConfig
}

export interface ListenerConfigPlanInput {
  /** What the listener should become (host/port/cert paths/publicUrl/trustedHosts). */
  readonly next: ListenerConfig
  /** The three rows exactly as `configEditor.entries()[].current` returned them. */
  readonly current: ListenerRowConfigs
  /** Evaluated `!!js` values from `ctx.get('webStartup')`, keyed by expression source. */
  readonly jsExprValues?: JsExprValueTable
  /** Extra names for `connection.trustedHosts`; defaults to the public URL host. */
  readonly trustedHostNames?: readonly string[]
}

export interface ListenerConfigPlan {
  /** Complete replacement config for each row — feed these to `edit()` verbatim. */
  readonly rows: ListenerRowConfigs
  readonly warnings: readonly ConfigPlanWarning[]
  readonly publicUrl: string
  readonly tls: { readonly certFile: string; readonly keyFile: string } | null
}

/** Required keys per row (from the bundle defaults in docs/spikes/config-editor.md). */
const REQUIRED_KEYS: Readonly<Record<ListenerRowId, readonly string[]>> = {
  webserver: ['host', 'port'],
  'web-runtime': [],
  connection: [],
}

/**
 * `https://[<ipv6>]:<port>/` — IPv6 literals must be bracketed in a URL.
 * Port 443 is omitted, every other port is explicit.
 */
export function formatPublicUrl(host: string, port: number): string {
  const authority = host.includes(':') ? `[${host}]` : host
  const suffix = port === 443 ? '' : `:${port}`
  return `https://${authority}${suffix}/`
}

function dedupe(values: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const value of values) {
    if (value === '' || seen.has(value)) continue
    seen.add(value)
    result.push(value)
  }
  return result
}

function hostNameOf(url: string): string | null {
  try {
    return new URL(url).hostname
  } catch {
    return null
  }
}

/** Resolve the trusted host names to append for a listener config. */
export function trustedHostNamesFor(
  input: ListenerConfigPlanInput,
  publicUrl: string,
): string[] {
  if (input.trustedHostNames !== undefined) return dedupe(input.trustedHostNames)
  const host = hostNameOf(publicUrl)
  if (host === null || host === '') return []
  return [host]
}

/**
 * Build the three complete row configs that `applyListenerConfig` will write.
 *
 * Rows are produced in the spike's safe order — `webserver`, then `web-runtime`,
 * then `connection` (the spike notes the listener moves first, ~0.3 s before the
 * other two, and that every `edit()` is a full profile reconciliation).
 */
export function planListenerConfig(input: ListenerConfigPlanInput): ListenerConfigPlan {
  const { next } = input
  const warnings: ConfigPlanWarning[] = []
  const collect = (warning: ConfigPlanWarning): void => {
    warnings.push(warning)
  }

  const publicUrl = next.publicUrl ?? formatPublicUrl(next.host, next.port)

  const tls =
    next.certFile !== undefined && next.keyFile !== undefined
      ? { certFile: next.certFile, keyFile: next.keyFile }
      : null

  if (tls === null) {
    collect({
      code: 'missing-key',
      row: 'webserver',
      key: 'tls',
      message:
        'no certificate path was supplied; the webserver row keeps its current tls value ' +
        'and the listener stays on the previous certificate',
    })
  } else {
    for (const [key, value] of [
      ['certFile', tls.certFile],
      ['keyFile', tls.keyFile],
    ] as const) {
      if (!value.startsWith('/')) {
        collect({
          code: 'non-absolute-path',
          row: 'webserver',
          key: `tls.${key}`,
          message: `tls.${key} must be an absolute path; "${value}" makes the editor roll the write back`,
        })
      }
    }
  }

  const webserver = mergeRowConfig(
    input.current.webserver,
    {
      host: next.host,
      port: next.port,
      ...(tls === null ? {} : { tls }),
    },
    {
      row: 'webserver',
      ...(input.jsExprValues === undefined ? {} : { jsExprValues: input.jsExprValues }),
      requiredKeys: REQUIRED_KEYS.webserver,
      onWarning: collect,
    },
  )

  const webRuntime = mergeRowConfig(
    input.current['web-runtime'],
    { publicUrl },
    {
      row: 'web-runtime',
      ...(input.jsExprValues === undefined ? {} : { jsExprValues: input.jsExprValues }),
      requiredKeys: REQUIRED_KEYS['web-runtime'],
      onWarning: collect,
    },
  )

  // `connection.trustedHosts` may be a literal list or the `ctx.webStartup.trustedHosts`
  // expression. Only an evaluated value can be extended, so an unresolved expression
  // is left untouched (and warned about) rather than destroyed.
  const currentTrustedHosts = input.current.connection.trustedHosts
  let resolvedTrustedHosts: readonly string[] | null = null
  if (Array.isArray(currentTrustedHosts)) {
    resolvedTrustedHosts = currentTrustedHosts.filter(
      (value): value is string => typeof value === 'string',
    )
  } else if (isJsExprNode(currentTrustedHosts)) {
    const evaluated = input.jsExprValues?.[currentTrustedHosts.__jsExpr]
    if (Array.isArray(evaluated)) {
      resolvedTrustedHosts = evaluated.filter((value): value is string => typeof value === 'string')
    }
  } else {
    resolvedTrustedHosts = []
  }

  const desiredTrustedHosts =
    resolvedTrustedHosts === null
      ? null
      : dedupe([...resolvedTrustedHosts, ...trustedHostNamesFor(input, publicUrl)])

  if (desiredTrustedHosts === null && isJsExprNode(currentTrustedHosts)) {
    collect({
      code: 'unresolved-js-expr',
      row: 'connection',
      key: 'trustedHosts',
      message:
        `connection.trustedHosts is !!js (${currentTrustedHosts.__jsExpr}) and no evaluated value ` +
        'was provided; the expression is preserved but the new host name is NOT added, so the ' +
        'listener will reject requests for it (403)',
    })
  }

  const connection = mergeRowConfig(
    input.current.connection,
    desiredTrustedHosts === null ? {} : { trustedHosts: desiredTrustedHosts },
    {
      row: 'connection',
      ...(input.jsExprValues === undefined ? {} : { jsExprValues: input.jsExprValues }),
      requiredKeys: REQUIRED_KEYS.connection,
      onWarning: collect,
    },
  )

  return {
    rows: { webserver, 'web-runtime': webRuntime, connection },
    warnings,
    publicUrl,
    tls,
  }
}
