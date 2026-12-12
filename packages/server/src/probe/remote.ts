/**
 * Remote prober — `PROBER_URL` points at a stateless node that has IPv6 egress.
 *
 * docs/ARCHITECTURE.md §4: the node receives `{ ipv6, port, servername }` as
 * JSON and answers with a `ProbeResult`. This prober never throws: a broken or
 * unreachable node degrades to `unavailable`, which the contract explicitly says
 * is not a failure ("两者都不可用时返回 unavailable").
 */

import { ProbeResultSchema, type ProbeResult, type Prober } from '@dsh-link/shared'

/** The request body the remote node receives. */
export interface RemoteProbeRequest {
  ipv6: string
  port: number
  servername: string
}

/** Minimal `fetch` shape, injectable so tests never touch the network. */
export type ProbeFetch = (
  input: string,
  init: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal },
) => Promise<{
  ok: boolean
  status: number
  json(): Promise<unknown>
}>

export interface RemoteProberOptions {
  url: string
  /** Request budget (default 7000 ms: one handshake plus network slop). */
  timeoutMs?: number
  fetch?: ProbeFetch
  now?: () => number
}

function unavailable(now: () => number): ProbeResult {
  return { status: 'unavailable', checkedAt: new Date(now()).toISOString(), source: 'prober' }
}

/** Build the remote prober. */
export function createRemoteProber(options: RemoteProberOptions): Prober {
  const timeoutMs = options.timeoutMs ?? 7_000
  const now = options.now ?? Date.now
  const fetchImpl = options.fetch ?? (globalThis.fetch as unknown as ProbeFetch | undefined)

  return {
    async probe(target: { ipv6: string; port: number; servername: string }): Promise<ProbeResult> {
      if (fetchImpl === undefined) return unavailable(now)
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), timeoutMs)
      timer.unref?.()
      try {
        const body: RemoteProbeRequest = {
          ipv6: target.ipv6,
          port: target.port,
          servername: target.servername,
        }
        const response = await fetchImpl(options.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify(body),
          signal: controller.signal,
        })
        if (!response.ok) return unavailable(now)
        const parsed = ProbeResultSchema.safeParse(await response.json())
        if (!parsed.success) return unavailable(now)
        // The node's own clock is authoritative for `checkedAt`, but the probe
        // always comes from the prober side, never from a phone.
        return { ...parsed.data, source: 'prober' }
      } catch {
        return unavailable(now)
      } finally {
        clearTimeout(timer)
      }
    },
  }
}
