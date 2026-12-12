/**
 * Shared dependencies of every route module.
 *
 * `createApp` builds this once and hands it to `registerRoutes`; no route module
 * reaches for globals, so tests assemble the same graph with a PGlite context.
 */

import type { Prober } from '@dsh-link/shared'

import type { DomainContext } from '../domain/index.js'
import type { ServerConfig } from '../app.js'

export interface RouteDeps {
  /** Domain context: repositories, clock, DNS, rate limiter, TTLs. */
  ctx: DomainContext
  /** Validated environment (origins, secrets, limits). */
  config: ServerConfig
  /** Reachability prober (`direct` or `PROBER_URL`). */
  prober: Prober
  /** Version reported by `GET /v1/healthz`. */
  version: string
}
