import type { Clock } from '@dsh-link/shared'
import { DnsProviderError } from './errors.js'

/**
 * HTTP transport port.
 *
 * Structural on purpose (no `undici` types, no DOM `fetch`): production passes
 * the global `fetch`, tests pass a recorder. Everything the adapters need is
 * "send this request, give me status + text".
 */
export interface HttpResponseLike {
  readonly ok: boolean
  readonly status: number
  text(): Promise<string>
}

export interface FetchRequestInit {
  method: 'GET' | 'POST'
  headers: Record<string, string>
  body?: string
}

export type FetchLike = (url: string, init: FetchRequestInit) => Promise<HttpResponseLike>

/**
 * The runtime's global `fetch` (undici in Node ≥ 18).
 *
 * Resolved lazily so importing this module — or a provider built with an
 * injected `fetch` — never touches the network stack.
 */
export function defaultFetch(): FetchLike {
  const candidate = (globalThis as { fetch?: unknown }).fetch
  if (typeof candidate !== 'function') {
    throw new DnsProviderError(
      'internal',
      'global fetch is unavailable; pass an explicit fetch to the DNS provider',
    )
  }
  return candidate as unknown as FetchLike
}

/** Parse a JSON body, mapping malformed responses to `internal`. */
export function parseJsonBody<T>(body: string, label: string): T {
  try {
    return JSON.parse(body) as T
  } catch {
    throw new DnsProviderError('internal', `${label} returned a non-JSON response`)
  }
}

/** Wall clock + timer used by the adapters (`Clock` from docs/CONTRACTS.md §4). */
export const systemClock: Clock = {
  now: () => Date.now(),
  sleep: (ms: number) =>
    new Promise<void>((resolve) => {
      if (!(ms > 0)) {
        resolve()
        return
      }
      setTimeout(resolve, ms)
    }),
}
