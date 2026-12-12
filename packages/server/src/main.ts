/**
 * Server entry point (docs/TASKS.md T4).
 *
 * Boot order matters: validate the environment, open the database, migrate,
 * build the ports, then listen. `DNS_PROVIDER` is parsed by `createDnsProvider`,
 * which fails fast for a missing/unknown value (contract §11.6) instead of
 * silently falling back to `fake` and handing out unreachable hostnames.
 *
 * `DATABASE_URL` accepts `postgres://…` (production `pg` pool) and
 * `pglite:<dir>` / `pglite:` (in-process PostgreSQL for the start-up smoke
 * test). Nothing else is guessed.
 */

import { readFile } from 'node:fs/promises'

import type { Clock, Logger } from '@dsh-link/shared'

import { createApp, loadServerConfig, type ServerConfig } from './app.js'
import { PGliteQueryable } from './db/adapters/pglite.js'
import { PgQueryable, createPgPool } from './db/adapters/pg-pool.js'
import { migrate } from './db/migrations/index.js'
import { createRepositories } from './db/repositories/index.js'
import type { Queryable } from './db/queryable.js'
import { isDnsProviderError, createDnsProvider } from './dns/index.js'
import type { DomainContext } from './domain/index.js'
import { RepositoryRateLimiter, nodeRandomBytes } from './domain/index.js'
import { createProber } from './probe/index.js'

/** Drain budget for SIGTERM: stop accepting, then force-close. */
export const SHUTDOWN_DRAIN_MS = 10_000

interface OpenDatabase {
  db: Queryable
  close(): Promise<void>
}

/** The runtime clock shared by the domain context and the rate limiter. */
const systemClock: Clock = {
  now: () => Date.now(),
  sleep: (ms, signal) =>
    new Promise<void>((resolve, reject) => {
      if (signal?.aborted === true) {
        reject(new Error('aborted'))
        return
      }
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort)
        resolve()
      }, ms)
      const onAbort = (): void => {
        clearTimeout(timer)
        reject(new Error('aborted'))
      }
      signal?.addEventListener('abort', onAbort, { once: true })
    }),
}

/** A structured logger on stdout, honouring `LOG_LEVEL`. */
function createLogger(config: ServerConfig): Logger {
  const order = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']
  const threshold = order.indexOf(config.logLevel === 'silent' ? 'silent' : config.logLevel)
  const enabled = (level: string): boolean => order.indexOf(level) <= threshold
  const write = (level: string, message: string, args: unknown[]): void => {
    if (!enabled(level)) return
    const line = JSON.stringify({
      level,
      time: new Date().toISOString(),
      message,
      ...(args.length === 0 ? {} : { detail: args }),
    })
    if (level === 'error' || level === 'fatal') process.stderr.write(`${line}\n`)
    else process.stdout.write(`${line}\n`)
  }
  return {
    debug: (message, ...args) => write('debug', message, args),
    info: (message, ...args) => write('info', message, args),
    warn: (message, ...args) => write('warn', message, args),
    error: (message, ...args) => write('error', message, args),
  }
}

/**
 * Open the database named by `DATABASE_URL`.
 *
 * `pglite:<dir>` keeps the smoke test hermetic (no Postgres server); anything
 * else must be a `postgres://` URL so a typo cannot silently start an empty DB.
 */
export async function openDatabase(databaseUrl: string): Promise<OpenDatabase> {
  if (databaseUrl.startsWith('pglite:')) {
    const rest = databaseUrl.slice('pglite:'.length).replace(/^\/\//, '')
    const dataDir = rest.length === 0 || rest === ':memory:' ? undefined : rest
    const pglite = await PGliteQueryable.open(dataDir === undefined ? {} : { dataDir })
    return { db: pglite, close: () => pglite.close() }
  }
  if (/^postgres(ql)?:\/\//.test(databaseUrl)) {
    const pool = createPgPool(databaseUrl)
    return { db: new PgQueryable(pool), close: () => pool.end() }
  }
  throw new Error(
    'DATABASE_URL must be a postgres:// URL or pglite:<dir> (nothing else is guessed)',
  )
}

async function readVersion(): Promise<string> {
  try {
    const raw = await readFile(new URL('../package.json', import.meta.url), 'utf8')
    const parsed = JSON.parse(raw) as { version?: unknown }
    return typeof parsed.version === 'string' ? parsed.version : '0.1.0'
  } catch {
    return '0.1.0'
  }
}

async function main(): Promise<void> {
  const version = await readVersion()
  const config = loadServerConfig(process.env, { version })
  const logger = createLogger(config)
  // Before any I/O: an unknown or missing DNS_PROVIDER must abort the boot.
  const dns = createDnsProvider(process.env, { clock: systemClock })

  const database = await openDatabase(config.databaseUrl)
  try {
    const applied = await migrate(database.db)
    if (applied.length > 0) logger.info('migrations applied', { applied })
    const repos = createRepositories(database.db)
    const ctx: DomainContext = {
      repos,
      clock: systemClock,
      random: nodeRandomBytes,
      logger,
      baseDomain: config.baseDomain,
      rpId: config.rpId,
      rpName: config.rpName,
      publicUrl: config.publicUrl,
      dns,
      rateLimiter: new RepositoryRateLimiter(repos.rateLimits, systemClock),
      dnsTtl: config.dnsTtl,
      sessionTtlMs: config.sessionTtlMs,
      stepUpTtlMs: config.stepUpTtlMs,
      challengeTtlMs: config.challengeTtlMs,
      hostCodeTtlMs: config.hostCodeTtlMs,
    }

    const prober = createProber({
      proberUrl: config.proberUrl,
      direct: { now: systemClock.now },
      remote: { now: systemClock.now },
    })

    const app = await createApp({ config, ctx, prober, version, logger })
    await app.listen({ port: config.port, host: config.host })
    logger.info('dsh-link server listening', {
      url: config.publicUrl,
      baseDomain: config.baseDomain,
      port: config.port,
      prober: config.proberUrl === undefined ? 'direct' : 'remote',
    })

    let closing = false
    const shutdown = (signal: string): void => {
      if (closing) return
      closing = true
      logger.info('shutting down', { signal, drainMs: SHUTDOWN_DRAIN_MS })
      // Stop accepting new connections first; `close` resolves once in-flight
      // requests finish, so the database is only closed afterwards.
      const force = setTimeout(() => {
        logger.error('drain timeout exceeded, forcing exit')
        process.exit(1)
      }, SHUTDOWN_DRAIN_MS)
      force.unref()
      void app
        .close()
        .then(() => database.close())
        .catch((error: unknown) => logger.error('shutdown failed', error))
        .finally(() => {
          clearTimeout(force)
          process.exit(0)
        })
    }
    process.on('SIGTERM', () => shutdown('SIGTERM'))
    process.on('SIGINT', () => shutdown('SIGINT'))
  } catch (error) {
    await database.close().catch(() => undefined)
    throw error
  }
}

main().catch((error: unknown) => {
  if (isDnsProviderError(error)) {
    process.stderr.write(`invalid DNS provider configuration: ${error.code}: ${error.message}\n`)
  } else {
    process.stderr.write(
      `server failed to start: ${error instanceof Error ? error.message : String(error)}\n`,
    )
  }
  process.exit(1)
})
