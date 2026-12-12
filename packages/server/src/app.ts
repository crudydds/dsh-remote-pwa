/**
 * Fastify application assembly (docs/TASKS.md T4).
 *
 * Everything that is *policy* lives here so the route modules stay thin:
 *
 * - environment parsing with fail-fast validation (`loadServerConfig`);
 * - `trustProxy` (so `request.ip` is the phone's address behind the reverse proxy);
 * - a 16 KiB body limit, JSON only;
 * - security headers (CSP is added by the static handler, §12.4);
 * - the single error mapper (§9.6) and a JSON 404;
 * - `/app/` static hosting, `/` → `/app/`, `GET /v1/healthz`;
 * - a hard failure when `rateLimiter` is missing (§12.9).
 */

import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import cookie from '@fastify/cookie'
import Fastify, { type FastifyInstance } from 'fastify'

import type { Logger, Prober } from '@dsh-link/shared'

import type { DomainContext } from './domain/index.js'
import { describeErrorForLog, mapError } from './routes/errors.js'
import { registerRoutes } from './routes/index.js'
import { registerStaticRoutes } from './routes/static.js'

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

/** Validated server configuration; every TTL is in milliseconds. */
export interface ServerConfig {
  /** Listen port (`PORT`, default 3080). */
  port: number
  /** Listen address (`HOST`, default `0.0.0.0`). */
  host: string
  /** Public service origin, e.g. `https://api.example.com` (`PUBLIC_URL`). */
  publicUrl: string
  /** Zone the host subdomains live under (`DSH_BASE_DOMAIN`). */
  baseDomain: string
  /** WebAuthn relying-party id (`RP_ID`, default: `PUBLIC_URL` hostname). */
  rpId: string
  /** WebAuthn relying-party name (`RP_NAME`). */
  rpName: string
  /** HMAC key for the session cookie (`SESSION_SECRET`). */
  sessionSecret: string
  /** Bearer token for §2.5 (`ADMIN_TOKEN`). */
  adminToken: string
  /** PostgreSQL connection string, or `pglite:<dir>` for a local database. */
  databaseUrl: string
  /** Remote prober node (`PROBER_URL`); unset means "probe directly". */
  proberUrl?: string
  /** Directory of the built phone UI (`WEB_DIST`, default `packages/web/dist`). */
  webDistDir: string
  /** Trust `X-Forwarded-*` (`TRUST_PROXY`); enable it behind the reverse proxy. */
  trustProxy: boolean
  /** Fastify/pino level, or `silent` in tests (`LOG_LEVEL`). */
  logLevel: string
  /** Request body limit: 16 KiB (contract T4). */
  bodyLimitBytes: number
  /** AAAA/TXT TTL in seconds (`DNS_TTL`, default 60). */
  dnsTtl: number
  sessionTtlMs: number
  stepUpTtlMs: number
  challengeTtlMs: number
  hostCodeTtlMs: number
  /** How long `PUT .../acme-challenge` waits for the TXT to be visible. */
  txtWaitTimeoutMs: number
  /** Reported by `GET /v1/healthz`. */
  version: string
}

const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const

function requireEnv(env: Record<string, string | undefined>, name: string): string {
  const value = env[name]
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`${name} is required`)
  }
  return value.trim()
}

function intEnv(
  env: Record<string, string | undefined>,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = env[name]
  if (raw === undefined || raw.trim().length === 0) return fallback
  const value = Number(raw)
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max} (got ${raw})`)
  }
  return value
}

function boolEnv(
  env: Record<string, string | undefined>,
  name: string,
  fallback: boolean,
): boolean {
  const raw = env[name]
  if (raw === undefined || raw.trim().length === 0) return fallback
  const value = raw.trim().toLowerCase()
  if (['1', 'true', 'yes', 'on'].includes(value)) return true
  if (['0', 'false', 'no', 'off'].includes(value)) return false
  throw new Error(`${name} must be a boolean (got ${raw})`)
}

/**
 * `packages/web/dist`, relative to this module.
 *
 * `src/app.ts` and `dist/app.js` both sit two levels under `packages/`, but a
 * nested build layout (`dist/src/app.js`) would resolve to the wrong directory,
 * so the path is verified and, failing that, searched upwards.
 */
export function defaultWebDistDir(): string {
  const moduleDir = dirname(fileURLToPath(import.meta.url))
  const direct = join(moduleDir, '..', '..', 'web', 'dist')
  if (existsSync(direct)) return direct
  let current = moduleDir
  for (let depth = 0; depth < 6; depth += 1) {
    current = dirname(current)
    const nested = join(current, 'web', 'dist')
    if (existsSync(nested)) return nested
    const workspace = join(current, 'packages', 'web', 'dist')
    if (existsSync(workspace)) return workspace
  }
  return direct
}

/**
 * Parse and validate the environment. Throws on the first problem: a server that
 * guesses a secret or a domain is worse than a server that refuses to start.
 *
 * `DNS_PROVIDER` is validated by `createDnsProvider` (T3), which is called from
 * `main.ts` before this function's result is used.
 */
export function loadServerConfig(
  env: Record<string, string | undefined>,
  options: { version?: string } = {},
): ServerConfig {
  const publicUrlRaw = requireEnv(env, 'PUBLIC_URL')
  let publicUrl: URL
  try {
    publicUrl = new URL(publicUrlRaw)
  } catch {
    throw new Error(`PUBLIC_URL must be an absolute URL (got ${publicUrlRaw})`)
  }
  const localHost = ['localhost', '127.0.0.1', '::1'].includes(publicUrl.hostname)
  if (publicUrl.protocol !== 'https:' && !(publicUrl.protocol === 'http:' && localHost)) {
    throw new Error(`PUBLIC_URL must use https (got ${publicUrlRaw})`)
  }

  const baseDomain = requireEnv(env, 'DSH_BASE_DOMAIN').toLowerCase().replace(/\.$/, '')
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(baseDomain)) {
    throw new Error(`DSH_BASE_DOMAIN must be a domain name (got ${baseDomain})`)
  }

  const sessionSecret = requireEnv(env, 'SESSION_SECRET')
  if (sessionSecret.length < 32) {
    throw new Error('SESSION_SECRET must be at least 32 characters')
  }
  const adminToken = requireEnv(env, 'ADMIN_TOKEN')
  if (adminToken.length < 16) {
    throw new Error('ADMIN_TOKEN must be at least 16 characters')
  }

  const logLevel = (env.LOG_LEVEL ?? 'info').trim().toLowerCase()
  if (!(LOG_LEVELS as readonly string[]).includes(logLevel)) {
    throw new Error(`LOG_LEVEL must be one of ${LOG_LEVELS.join(' | ')} (got ${logLevel})`)
  }

  const proberUrl = env.PROBER_URL?.trim()
  if (proberUrl !== undefined && proberUrl.length > 0) {
    try {
      new URL(proberUrl)
    } catch {
      throw new Error(`PROBER_URL must be an absolute URL (got ${proberUrl})`)
    }
  }

  const config: ServerConfig = {
    port: intEnv(env, 'PORT', 3080, 1, 65_535),
    host: env.HOST?.trim() || '0.0.0.0',
    publicUrl: publicUrl.origin,
    baseDomain,
    rpId: env.RP_ID?.trim() || publicUrl.hostname,
    rpName: env.RP_NAME?.trim() || 'DSH Link',
    sessionSecret,
    adminToken,
    databaseUrl: requireEnv(env, 'DATABASE_URL'),
    webDistDir: env.WEB_DIST?.trim() || defaultWebDistDir(),
    trustProxy: boolEnv(env, 'TRUST_PROXY', false),
    logLevel,
    bodyLimitBytes: 16 * 1024,
    dnsTtl: intEnv(env, 'DNS_TTL', 60, 1, 86_400),
    sessionTtlMs: 7 * 24 * 60 * 60 * 1000,
    stepUpTtlMs: 5 * 60 * 1000,
    challengeTtlMs: 5 * 60 * 1000,
    hostCodeTtlMs: 5 * 60 * 1000,
    txtWaitTimeoutMs: intEnv(env, 'ACME_TXT_WAIT_MS', 10_000, 0, 120_000),
    version: options.version ?? '0.1.0',
  }
  if (proberUrl !== undefined && proberUrl.length > 0) config.proberUrl = proberUrl
  return config
}

/** Refuse the configuration combinations that silently weaken security. */
export function assertConfigUsable(config: ServerConfig): void {
  if (config.sessionSecret.length < 32) throw new Error('SESSION_SECRET is too short')
  if (config.bodyLimitBytes > 16 * 1024) throw new Error('body limit must not exceed 16 KiB')
  new URL(config.publicUrl)
}

/* ------------------------------------------------------------------ */
/* Application                                                         */
/* ------------------------------------------------------------------ */

export interface CreateAppOptions {
  config: ServerConfig
  ctx: DomainContext
  prober: Prober
  /** Version override (defaults to `config.version`). */
  version?: string
  /** Static root override (defaults to `config.webDistDir`). */
  webDistDir?: string
  /** A logger used by the error handler; defaults to a no-op. */
  logger?: Logger
}

const NOOP_LOGGER: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

/** Build the Fastify instance. The caller owns `listen`/`close`. */
export async function createApp(options: CreateAppOptions): Promise<FastifyInstance> {
  const { config, ctx, prober } = options
  assertConfigUsable(config)

  // §12.9: a missing rate limiter is a configuration bug, not a degraded mode.
  if (ctx.rateLimiter === undefined) {
    throw new Error('rateLimiter is required: pass RepositoryRateLimiter (or MemoryRateLimiter)')
  }

  const logger = options.logger ?? NOOP_LOGGER
  const app = Fastify({
    logger: config.logLevel === 'silent' ? false : { level: config.logLevel },
    // Real client IP behind the reverse proxy; off by default so a direct
    // connection cannot spoof `X-Forwarded-For` to dodge IP rate limits.
    trustProxy: config.trustProxy,
    bodyLimit: config.bodyLimitBytes,
    disableRequestLogging: true,
  })

  await app.register(cookie)

  // Security headers for every response; the CSP is added by the `/app/` handler.
  app.addHook('onSend', async (request, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff')
    reply.header('referrer-policy', 'no-referrer')
    reply.header('x-frame-options', 'DENY')
    reply.header('permissions-policy', 'camera=(), microphone=(), geolocation=()')
    if (request.url.startsWith('/v1/')) reply.header('cache-control', 'no-store')
    return payload
  })

  app.setErrorHandler((error, request, reply) => {
    const { status, body } = mapError(error)
    const entry = describeErrorForLog(error, status)
    if (status >= 500) {
      // Full detail in the log; the response body stays generic (§9.6).
      logger.error(`${request.method} ${request.url} failed`, entry)
    } else {
      logger.debug(`${request.method} ${request.url} rejected`, entry)
    }
    if (body.error.code === 'rate_limited') {
      const details = body.error.details as { retryAfterSeconds?: unknown } | undefined
      const retryAfter = details?.retryAfterSeconds
      // Address reports are limited in the domain (§9.5), which cannot know the
      // HTTP header; that is the only 60-second bucket, so it is the fallback.
      const seconds =
        typeof retryAfter === 'number' && retryAfter >= 0 ? Math.ceil(retryAfter) : 60
      reply.header('retry-after', String(seconds))
    }
    void reply.code(status).send(body)
  })

  app.setNotFoundHandler((_request, reply) => {
    void reply.code(404).send({ error: { code: 'not_found', message: 'route not found' } })
  })

  registerRoutes(app, {
    ctx,
    config,
    prober,
    version: options.version ?? config.version,
  })
  registerStaticRoutes(app, options.webDistDir ?? config.webDistDir)

  await app.ready()
  return app
}
