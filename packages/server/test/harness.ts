/**
 * Test harness.
 *
 * Every test runs against a real PostgreSQL (PGlite) database in a temporary
 * directory, so the SQL is exercised for real. Nothing touches `$DSH_HOME` or
 * the network.
 */

import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import type { Clock, Logger } from '@dsh-link/shared'

import { PGliteQueryable } from '../src/db/adapters/pglite.js'
import { migrate } from '../src/db/migrations/index.js'
import { createRepositories, type Repositories } from '../src/db/repositories/index.js'
import type { DomainContext } from '../src/domain/context.js'
import { MemoryRateLimiter } from '../src/domain/rate-limit.js'

/** A clock the tests can move by hand. */
export class TestClock implements Clock {
  #now: number

  constructor(start = Date.parse('2026-01-01T00:00:00.000Z')) {
    this.#now = start
  }

  now(): number {
    return this.#now
  }

  sleep(): Promise<void> {
    return Promise.resolve()
  }

  /** Move the clock forward. */
  advance(ms: number): void {
    this.#now += ms
  }

  /** Set the clock to an absolute timestamp. */
  set(timestamp: number): void {
    this.#now = timestamp
  }
}

/** A logger that keeps the messages, so tests can assert on them. */
export class TestLogger implements Logger {
  readonly messages: { level: string; message: string; args: unknown[] }[] = []

  debug(message: string, ...args: unknown[]): void {
    this.messages.push({ level: 'debug', message, args })
  }

  info(message: string, ...args: unknown[]): void {
    this.messages.push({ level: 'info', message, args })
  }

  warn(message: string, ...args: unknown[]): void {
    this.messages.push({ level: 'warn', message, args })
  }

  error(message: string, ...args: unknown[]): void {
    this.messages.push({ level: 'error', message, args })
  }
}

/** A deterministic random source (xorshift), so failures are reproducible. */
export function seededRandom(seed = 0x2545f491): (length: number) => Uint8Array {
  let state = seed >>> 0
  return (length: number) => {
    const out = new Uint8Array(length)
    for (let index = 0; index < length; index += 1) {
      state ^= state << 13
      state >>>= 0
      state ^= state >>> 17
      state ^= state << 5
      state >>>= 0
      out[index] = state & 0xff
    }
    return out
  }
}

/** A DNS provider double that records the calls made by the domain layer. */
export class FakeDnsProvider {
  readonly aaaa: { fqdn: string; ipv6: string; ttl: number }[] = []
  readonly txt: { fqdn: string; values: string[] }[] = []
  readonly deleted: string[] = []
  readonly cleared: string[] = []

  readonly name = 'fake'

  async upsertAaaa(fqdn: string, ipv6: string, ttl: number): Promise<void> {
    this.aaaa.push({ fqdn, ipv6, ttl })
  }

  async deleteAaaa(fqdn: string): Promise<void> {
    this.deleted.push(fqdn)
  }

  async setTxt(fqdn: string, values: string[]): Promise<void> {
    this.txt.push({ fqdn, values })
  }

  async clearTxt(fqdn: string): Promise<void> {
    this.cleared.push(fqdn)
  }

  async waitForTxt(): Promise<boolean> {
    return true
  }
}

/** Everything a test needs. */
export interface TestContext {
  db: PGliteQueryable
  repos: Repositories
  ctx: DomainContext
  clock: TestClock
  logger: TestLogger
  dns: FakeDnsProvider
  limiter: MemoryRateLimiter
  /** Read a raw scalar out of any table (used to assert "only hashes stored"). */
  raw<T = unknown>(sql: string, params?: unknown[]): Promise<T[]>
  cleanup(): Promise<void>
}

/** Build a fresh database + domain context. */
export async function createTestContext(
  options: { baseDomain?: string; rpId?: string; publicUrl?: string } = {},
): Promise<TestContext> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-link-server-test-'))
  const db = await PGliteQueryable.open({ dataDir: dir })
  await migrate(db)
  const repos = createRepositories(db)
  const clock = new TestClock()
  const logger = new TestLogger()
  const dns = new FakeDnsProvider()
  const limiter = new MemoryRateLimiter(clock)

  const ctx: DomainContext = {
    repos,
    clock,
    random: seededRandom(),
    logger,
    baseDomain: options.baseDomain ?? 'dsh.example.com',
    rpId: options.rpId ?? 'api.example.com',
    rpName: 'DSH Link',
    publicUrl: options.publicUrl ?? 'https://api.example.com',
    dns,
    dnsTtl: 60,
    rateLimiter: limiter,
    sessionTtlMs: 7 * 24 * 60 * 60 * 1000,
    stepUpTtlMs: 5 * 60 * 1000,
    challengeTtlMs: 5 * 60 * 1000,
    hostCodeTtlMs: 5 * 60 * 1000,
  }

  const raw = async <T = unknown>(sql: string, params: unknown[] = []): Promise<T[]> => {
    const result = await db.query(sql, params as never[])
    return result.rows as T[]
  }

  const cleanup = async (): Promise<void> => {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }

  return { db, repos, ctx, clock, logger, dns, limiter, raw, cleanup }
}
