/**
 * The dependency bundle every domain use case receives.
 *
 * The domain layer depends on the repository interfaces, the shared `Clock` /
 * `Logger` ports and an injected random source. It never imports `pg`, Fastify
 * or any HTTP module.
 */

import type { Clock, DnsProvider, Logger, RandomBytes } from '@dsh-link/shared'

import type { Repositories } from '../db/repositories/index.js'
import type { RateLimiter } from './rate-limit.js'

/** A random source that returns the requested number of bytes. */
export type RandomSource = RandomBytes

/** The dependency context of the domain layer. */
export interface DomainContext {
  /** Repositories (data access only). */
  repos: Repositories
  /** Injectable clock, so tests can control time. */
  clock: Clock
  /** Injectable CSPRNG. */
  random: RandomSource
  /** Injectable logger. */
  logger: Logger
  /** Base domain for subdomains, e.g. `dsh.example.com`. */
  baseDomain: string
  /** WebAuthn relying-party id. */
  rpId: string
  /** WebAuthn relying-party display name. */
  rpName: string
  /** Public origin of the service, used to build `verificationUri`. */
  publicUrl: string
  /** DNS provider port; only called, never implemented here. */
  dns?: DnsProvider
  /**
   * Rate limiter port (contract §1, §9.5). The domain decides *whether* a call
   * is limited and which bucket it belongs to; the route layer only supplies
   * the key (client IP / hostId). Omitted means "not enforced".
   */
  rateLimiter?: RateLimiter
  /** TTL (seconds) used for AAAA records. */
  dnsTtl: number
  /** Session absolute lifetime in milliseconds (default: 7 days). */
  sessionTtlMs: number
  /** How long a step-up stays valid in milliseconds (default: 5 minutes). */
  stepUpTtlMs: number
  /** How long a challenge stays valid in milliseconds (default: 5 minutes). */
  challengeTtlMs: number
  /** How long a host code stays valid in milliseconds (default: 5 minutes). */
  hostCodeTtlMs: number
}

/** Options shared by the use cases that need a random source of their own. */
export type DomainOptions = Pick<DomainContext, 'clock' | 'random' | 'logger'>
