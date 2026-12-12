import type { Clock } from '@dsh-link/shared'
import type { AuthoritativeQuerier } from './authoritative.js'

/**
 * `waitForTxt` core, shared by every real adapter (docs/TASKS.md T3, item 4).
 *
 * Rule that matters: **every expected value must be visible on every
 * authoritative nameserver**. ACME validators pick one NS at random, so a
 * value that is only visible on half the fleet means the validation can still
 * fail; returning `true` there would push a doomed challenge at the client.
 * Partial visibility is reported through `missing` so callers can log it.
 */

export interface TxtVisibility {
  /** True only when every expected value is visible on every nameserver. */
  visible: boolean
  nameservers: string[]
  /** Values seen per nameserver (empty array = queried, value absent/error). */
  perNameserver: Record<string, string[]>
  /** Expected values not yet visible everywhere. */
  missing: string[]
}

export interface TxtVisibilityOptions {
  querier: AuthoritativeQuerier
  zone: string
  ownerName: string
  values: readonly string[]
}

export interface WaitForTxtOptions extends TxtVisibilityOptions {
  clock: Clock
  timeoutMs: number
  /** First retry delay. Default 500 ms. */
  initialDelayMs?: number
  /** Backoff ceiling. Default 5000 ms. */
  maxDelayMs?: number
  /**
   * Safety bound on polling rounds so a clock that never advances cannot hang a
   * request forever. Default 200.
   */
  maxAttempts?: number
}

export const DEFAULT_INITIAL_DELAY_MS = 500
export const DEFAULT_MAX_DELAY_MS = 5_000
export const DEFAULT_MAX_ATTEMPTS = 200

function uniqueNonEmpty(values: readonly string[]): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const value of values) {
    if (typeof value !== 'string' || value.length === 0) continue
    if (seen.has(value)) continue
    seen.add(value)
    out.push(value)
  }
  return out
}

/**
 * One pass: discover the authoritative NS, then query all of them **in
 * parallel**.
 *
 * Parallel because the queries are independent and each one can take a full
 * transport timeout: serially, a zone with three dead nameservers would stretch
 * a single round past the caller's whole `timeoutMs`, so `waitForTxt` would
 * report a result long after its deadline.
 *
 * Resolver/query failures are treated as "not visible yet" rather than thrown —
 * a flapping NS is exactly the case `waitForTxt` exists to ride out.
 */
export async function inspectTxtVisibility(options: TxtVisibilityOptions): Promise<TxtVisibility> {
  const expected = uniqueNonEmpty(options.values)
  const perNameserver: Record<string, string[]> = {}

  let nameservers: string[] = []
  try {
    nameservers = uniqueNonEmpty(await options.querier.resolveNs(options.zone))
  } catch {
    return { visible: false, nameservers: [], perNameserver, missing: expected }
  }
  if (nameservers.length === 0) {
    return { visible: false, nameservers, perNameserver, missing: expected }
  }

  await Promise.all(
    nameservers.map(async (nameserver) => {
      try {
        const result = await options.querier.queryTxt(nameserver, options.ownerName)
        perNameserver[nameserver] = uniqueNonEmpty(result.values)
      } catch {
        perNameserver[nameserver] = []
      }
    }),
  )

  const missing = expected.filter((value) =>
    nameservers.some((nameserver) => !(perNameserver[nameserver] ?? []).includes(value)),
  )
  return { visible: missing.length === 0, nameservers, perNameserver, missing }
}

/**
 * Poll the authoritative nameservers until all values are visible or the
 * deadline expires. Never throws for visibility reasons; returns the last
 * observation (so a caller can log `missing` and `nameservers`).
 */
export async function waitForTxt(options: WaitForTxtOptions): Promise<TxtVisibility> {
  const expected = uniqueNonEmpty(options.values)
  if (expected.length === 0) {
    return { visible: true, nameservers: [], perNameserver: {}, missing: [] }
  }

  const clock = options.clock
  const initialDelayMs = options.initialDelayMs ?? DEFAULT_INITIAL_DELAY_MS
  const maxDelayMs = options.maxDelayMs ?? DEFAULT_MAX_DELAY_MS
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS
  const deadline = clock.now() + Math.max(0, options.timeoutMs)

  let delay = Math.max(1, initialDelayMs)
  let observation = await inspectTxtVisibility(options)
  let attempts = 1

  while (!observation.visible) {
    if (attempts >= maxAttempts) return observation
    const remaining = deadline - clock.now()
    if (remaining <= 0) return observation
    await clock.sleep(Math.min(delay, remaining))
    delay = Math.min(Math.max(delay + 1, Math.round(delay * 1.5)), Math.max(maxDelayMs, 1))
    // Round-start budget check: a round costs at least one query per NS, so
    // starting one with no time left only moves the return past the deadline.
    if (clock.now() >= deadline) return observation
    observation = await inspectTxtVisibility(options)
    attempts += 1
  }
  return observation
}

/** Boolean-only form required by `DnsProvider.waitForTxt`. */
export async function waitForTxtVisible(options: WaitForTxtOptions): Promise<boolean> {
  const observation = await waitForTxt(options)
  return observation.visible
}
