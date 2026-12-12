/**
 * `direct` prober — the server dials the host itself.
 *
 * docs/ARCHITECTURE.md §4 / docs/TASKS.md T4: a full TLS handshake against
 * `[<ipv6>]:<port>` with `servername` set to the host's FQDN, validating the
 * certificate chain **and** the name, bounded by a 5 second timeout. The
 * server is known to have IPv6 egress, so this needs no extra infrastructure.
 *
 * Failure reasons are normalized to the four values the contract allows:
 * `refused` / `timeout` / `tls` / `dns`. The prober never throws: an exception
 * here would turn a routine "host is down" into a 500.
 */

import { connect, type TLSSocket } from 'node:tls'

import type { ProbeResult, Prober } from '@dsh-link/shared'

/** Default handshake budget (docs/TASKS.md T4: "超时 5 秒"). */
export const DIRECT_PROBE_TIMEOUT_MS = 5_000

/** The failure reasons the contract permits on a `ProbeResult`. */
export type ProbeFailureReason = 'refused' | 'timeout' | 'tls' | 'dns'

export interface DirectProberOptions {
  /** Handshake budget in milliseconds (default 5000). */
  timeoutMs?: number
  /**
   * Extra trusted CA certificates (PEM). Only used by tests, which run a TLS
   * server on `[::1]` with a self-signed CA: production trusts the system store.
   */
  ca?: string | string[]
  /** Clock injection, so `checkedAt` is deterministic in tests. */
  now?: () => number
  /** Socket factory injection (tests may want to observe the options). */
  connectImpl?: typeof connect
}

/**
 * Map a `net`/`tls` error to a contract reason.
 *
 * `ENOTFOUND` / `EAI_*` can only happen when the caller passed a name instead
 * of an address; they are still classified as `dns` so the operator sees the
 * difference between "no route" and "wrong target".
 */
export function classifyProbeError(error: unknown): ProbeFailureReason {
  const code = (error as { code?: unknown } | null)?.code
  const normalized = typeof code === 'string' ? code.toUpperCase() : ''
  switch (normalized) {
    case 'ECONNREFUSED':
    case 'ECONNRESET':
    case 'EHOSTUNREACH':
    case 'EHOSTDOWN':
    case 'ENETUNREACH':
    case 'ENETDOWN':
    case 'EADDRNOTAVAIL':
    case 'EPIPE':
      return 'refused'
    case 'ETIMEDOUT':
    case 'ESOCKETTIMEDOUT':
      return 'timeout'
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
    case 'EAI_FAIL':
    case 'EAI_NONAME':
    case 'EAI_NODATA':
      return 'dns'
    default:
      // Certificate errors (ERR_TLS_CERT_ALTNAME_INVALID, SELF_SIGNED_CERT_IN_CHAIN,
      // CERT_HAS_EXPIRED, UNABLE_TO_VERIFY_LEAF_SIGNATURE, EPROTO, ...) are all
      // "we reached something but could not trust it".
      return 'tls'
  }
}

function toResult(
  status: 'reachable' | 'unreachable',
  checkedAt: number,
  extra: { latencyMs?: number; reason?: ProbeFailureReason },
): ProbeResult {
  const result: ProbeResult = {
    status,
    checkedAt: new Date(checkedAt).toISOString(),
    source: 'prober',
  }
  if (extra.latencyMs !== undefined) result.latencyMs = extra.latencyMs
  if (extra.reason !== undefined) result.reason = extra.reason
  return result
}

/** Build the direct TLS prober. */
export function createDirectProber(options: DirectProberOptions = {}): Prober {
  const timeoutMs = options.timeoutMs ?? DIRECT_PROBE_TIMEOUT_MS
  const now = options.now ?? Date.now
  const connectImpl = options.connectImpl ?? connect

  return {
    async probe(target: { ipv6: string; port: number; servername: string }): Promise<ProbeResult> {
      const startedAt = now()
      return await new Promise<ProbeResult>((resolve) => {
        let settled = false
        let socket: TLSSocket | undefined
        // Held in an object so the closure can see the timer that is created
        // after the (possibly throwing) connect call.
        const pending: { timer?: ReturnType<typeof setTimeout> } = {}

        const finish = (
          status: 'reachable' | 'unreachable',
          reason?: ProbeFailureReason,
        ): void => {
          if (settled) return
          settled = true
          if (pending.timer !== undefined) clearTimeout(pending.timer)
          const latencyMs = Math.max(0, now() - startedAt)
          // Destroying after `secureConnect` is intentional: we only need the
          // handshake, never a request.
          socket?.destroy()
          resolve(toResult(status, now(), { latencyMs, reason }))
        }

        try {
          socket = connectImpl({
            host: target.ipv6,
            port: target.port,
            servername: target.servername,
            // Full chain + name validation (contract §4). Tests inject their CA.
            rejectUnauthorized: true,
            ...(options.ca === undefined ? {} : { ca: options.ca }),
            // The host is not an HTTP/2 endpoint for our purposes; ALPN keeps the
            // handshake from being rejected by an h2-only server.
            ALPNProtocols: ['h2', 'http/1.1'],
          })
        } catch (error) {
          // A malformed target (bad port, bad address) throws synchronously.
          resolve(
            toResult('unreachable', now(), {
              latencyMs: Math.max(0, now() - startedAt),
              reason: classifyProbeError(error),
            }),
          )
          return
        }

        const timer = setTimeout(() => finish('unreachable', 'timeout'), timeoutMs)
        pending.timer = timer
        // `unref` so a dangling probe never keeps the process alive at shutdown.
        timer.unref?.()

        socket.once('secureConnect', () => finish('reachable'))
        socket.once('error', (error: Error) => finish('unreachable', classifyProbeError(error)))
        socket.once('close', () => {
          // Closed without `secureConnect` and without an `error` event: the peer
          // dropped the handshake. Report it rather than hanging until the timer.
          finish('unreachable', 'tls')
        })
      })
    },
  }
}
