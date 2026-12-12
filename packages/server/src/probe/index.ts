/**
 * Probe layer entry point.
 *
 * Selection rule (docs/ARCHITECTURE.md §4, docs/TASKS.md T4):
 *
 * 1. `PROBER_URL` set  → the remote node probes (the server may not have the
 *    same IPv6 reachability as the deployment node);
 * 2. otherwise        → the server dials the host itself (`direct`);
 * 3. neither usable   → `unavailable`, which is **not** a failure.
 *
 * The composite only falls back to `direct` when the remote node answered
 * `unavailable` (down / broken / timed out): an explicit `unreachable` from the
 * node is a real verdict and is returned as-is.
 */

import type { ProbeResult, Prober } from '@dsh-link/shared'

import { createDirectProber, type DirectProberOptions } from './direct.js'
import { createRemoteProber, type RemoteProberOptions } from './remote.js'

export interface CreateProberOptions {
  /** `PROBER_URL`; when set the remote node is preferred. */
  proberUrl?: string | undefined
  /** Options for the direct prober (used when `proberUrl` is unset or degrades). */
  direct?: DirectProberOptions
  /** Options for the remote prober (`url` is filled from `proberUrl`). */
  remote?: Omit<RemoteProberOptions, 'url'>
  /** Force-disable the direct prober (tests, deployments without IPv6 egress). */
  disableDirect?: boolean
}

function unavailable(now: () => number): ProbeResult {
  return { status: 'unavailable', checkedAt: new Date(now()).toISOString(), source: 'prober' }
}

/** Build the prober selected by the environment. */
export function createProber(options: CreateProberOptions = {}): Prober {
  const now = options.direct?.now ?? options.remote?.now ?? Date.now
  const direct = options.disableDirect === true ? null : createDirectProber(options.direct)
  const remoteUrl = options.proberUrl?.trim()
  const remote = remoteUrl ? createRemoteProber({ ...options.remote, url: remoteUrl }) : null

  if (remote === null && direct === null) {
    return { probe: async (): Promise<ProbeResult> => unavailable(now) }
  }
  if (remote === null) return direct as Prober
  if (direct === null) return remote

  return {
    async probe(target): Promise<ProbeResult> {
      const result = await remote.probe(target)
      if (result.status !== 'unavailable') return result
      return await direct.probe(target)
    },
  }
}

export { createDirectProber, DIRECT_PROBE_TIMEOUT_MS, classifyProbeError } from './direct.js'
export type { DirectProberOptions, ProbeFailureReason } from './direct.js'
export { createRemoteProber } from './remote.js'
export type { ProbeFetch, RemoteProbeRequest, RemoteProberOptions } from './remote.js'
