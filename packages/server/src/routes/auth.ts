/**
 * Authentication, CSRF and rate limiting for the route layer.
 *
 * Three auth modes from docs/CONTRACTS.md §1:
 *
 * - `session`  — device session cookie, signed with `SESSION_SECRET` (HMAC-SHA256);
 * - `bearer`   — host device token, scoped to one `hostId`; cross-host is **404**;
 * - `stepup`   — `session` plus a Passkey assertion in the last 5 minutes.
 *
 * `admin` is a fourth, internal mode (Bearer `ADMIN_TOKEN`) used by §2.5 only.
 *
 * Every session/stepup **write** additionally passes the CSRF gate: the
 * `X-DshLink-Client: 1` header and a same-origin `Origin`. `none`/`bearer`
 * endpoints are exempt (they carry no ambient credential).
 */

import { createHmac, timingSafeEqual } from 'node:crypto'

import type { FastifyReply, FastifyRequest } from 'fastify'

import type { Clock } from '@dsh-link/shared'

import { DomainError, assertHostScope, isStepUp, resolveSession } from '../domain/index.js'
import type { DomainContext, ResolvedSession } from '../domain/index.js'
import type { ServerConfig } from '../app.js'

/** Session cookie name (docs/CONTRACTS.md §1). */
export const SESSION_COOKIE_NAME = 'dshlink_session'

/** Session lifetime: 7 days (docs/CONTRACTS.md §1). */
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000

/** CSRF double-check header the web client sends on every request. */
export const CSRF_HEADER = 'x-dshlink-client'
export const CSRF_HEADER_VALUE = '1'

/* ------------------------------------------------------------------ */
/* Session cookie                                                      */
/* ------------------------------------------------------------------ */

function hmac(secret: string, value: string): string {
  return createHmac('sha256', secret).update(value).digest('base64url')
}

/** Constant-time string comparison that tolerates length differences. */
function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8')
  const b = Buffer.from(right, 'utf8')
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

/**
 * Sign a session token for the cookie: `<token>.<hmac>`.
 *
 * The HMAC is verified before the database is touched, so a forged or corrupted
 * cookie costs no query and cannot be replayed against `sessions`.
 */
export function signSessionCookie(token: string, secret: string): string {
  return `${token}.${hmac(secret, token)}`
}

/** Verify a cookie value and return the plaintext session token, or `null`. */
export function readSessionCookie(value: string | undefined, secret: string): string | null {
  if (typeof value !== 'string') return null
  const separator = value.lastIndexOf('.')
  if (separator <= 0 || separator === value.length - 1) return null
  const token = value.slice(0, separator)
  const signature = value.slice(separator + 1)
  if (token.length === 0 || signature.length === 0) return null
  if (!safeEqual(signature, hmac(secret, token))) return null
  return token
}

/** Attach the session cookie to a response. */
export function setSessionCookie(
  reply: FastifyReply,
  token: string,
  secret: string,
  expiresAt: string,
): void {
  const remainingMs = Date.parse(expiresAt) - Date.now()
  const maxAge = Number.isFinite(remainingMs)
    ? Math.max(1, Math.ceil(remainingMs / 1000))
    : Math.floor(SESSION_TTL_MS / 1000)
  reply.setCookie(SESSION_COOKIE_NAME, signSessionCookie(token, secret), {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
    maxAge,
  })
}

/** Expire the session cookie (used when a session is revoked). */
export function clearSessionCookie(reply: FastifyReply): void {
  reply.setCookie(SESSION_COOKIE_NAME, '', {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
    maxAge: 0,
  })
}

/* ------------------------------------------------------------------ */
/* CSRF                                                                */
/* ------------------------------------------------------------------ */

/** The service origin (`https://api.example.com`) used for the same-origin check. */
export function originOf(config: ServerConfig): string {
  return new URL(config.publicUrl).origin
}

/**
 * CSRF gate for every `session`/`stepup` write (docs/CONTRACTS.md §1).
 *
 * Browsers always send `Origin` on non-GET requests, so a missing header is
 * rejected too: an old client that does not send it must fail closed.
 */
export function assertCsrf(config: ServerConfig, request: FastifyRequest): void {
  const header = request.headers[CSRF_HEADER]
  const value = Array.isArray(header) ? header[0] : header
  if (value !== CSRF_HEADER_VALUE) {
    throw new DomainError('forbidden', `missing ${CSRF_HEADER}: ${CSRF_HEADER_VALUE} header`)
  }

  const originHeader = request.headers.origin
  if (typeof originHeader !== 'string' || originHeader.length === 0) {
    throw new DomainError('forbidden', 'missing Origin header')
  }
  let origin: string
  try {
    origin = new URL(originHeader).origin
  } catch {
    throw new DomainError('forbidden', 'Origin header is not a valid origin')
  }
  if (origin !== originOf(config)) {
    throw new DomainError('forbidden', 'cross-origin request rejected')
  }
}

/* ------------------------------------------------------------------ */
/* Auth modes                                                          */
/* ------------------------------------------------------------------ */

/** Resolve the session cookie; `unauthorized` when absent, forged or expired. */
export async function requireSession(
  ctx: DomainContext,
  config: ServerConfig,
  request: FastifyRequest,
): Promise<ResolvedSession> {
  const raw = request.cookies?.[SESSION_COOKIE_NAME]
  const token = readSessionCookie(raw, config.sessionSecret)
  if (token === null) {
    throw new DomainError('unauthorized', 'authentication required')
  }
  // Expired sessions resolve to `null` in the domain layer; both cases are 401.
  const session = await resolveSession(ctx, { token })
  if (session === null) {
    throw new DomainError('unauthorized', 'session expired or revoked')
  }
  return session
}

/**
 * `session` + CSRF: every session write goes through here.
 *
 * The session is resolved first: an anonymous caller gets 401 (there is no
 * ambient credential to protect), and only an authenticated-but-forged request
 * gets 403. This also avoids handing out a CSRF oracle to unauthenticated clients.
 */
export async function requireSessionWrite(
  ctx: DomainContext,
  config: ServerConfig,
  request: FastifyRequest,
): Promise<ResolvedSession> {
  const session = await requireSession(ctx, config, request)
  assertCsrf(config, request)
  return session
}

/**
 * `stepup`: a session whose last Passkey assertion is less than 5 minutes old.
 *
 * The 403 carries `details.stepup = true` so the client knows to run an
 * assertion rather than to re-login.
 */
export async function requireStepUp(
  ctx: DomainContext,
  config: ServerConfig,
  request: FastifyRequest,
): Promise<ResolvedSession> {
  const session = await requireSession(ctx, config, request)
  assertCsrf(config, request)
  if (!(await isStepUp(ctx, { sessionId: session.sessionId }))) {
    throw new DomainError('forbidden', 'step-up authentication required', {
      details: { stepup: true },
    })
  }
  return session
}

/** The sentinel error for "step-up required" (used by tests and the UI contract). */
export function stepUpRequiredError(): DomainError {
  return new DomainError('forbidden', 'step-up authentication required', {
    details: { stepup: true },
  })
}

/** Parse `Authorization: Bearer <token>`; `unauthorized` when malformed. */
export function readBearerToken(request: FastifyRequest): string {
  const header = request.headers.authorization
  if (typeof header !== 'string') {
    throw new DomainError('unauthorized', 'bearer token required')
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim())
  if (match === null || match[1] === undefined || match[1].length === 0) {
    throw new DomainError('unauthorized', 'authorization header must be a bearer token')
  }
  return match[1].trim()
}

/**
 * `bearer` auth for a host-scoped route.
 *
 * `assertHostScope` throws `not_found` for another host's id, which is exactly
 * the contract's "cross host is always 404" (§2.3): a token never learns that
 * the other host exists.
 */
export async function requireHostToken(
  ctx: DomainContext,
  request: FastifyRequest,
  hostId: string,
): Promise<{ token: string; hostId: string }> {
  const token = readBearerToken(request)
  await assertHostScope(ctx, { token, hostId })
  return { token, hostId }
}

/** `admin` auth: constant-time comparison against `ADMIN_TOKEN`. */
export function requireAdmin(config: ServerConfig, request: FastifyRequest): void {
  const token = readBearerToken(request)
  if (!safeEqual(token, config.adminToken)) {
    throw new DomainError('unauthorized', 'admin token is not valid')
  }
}

/* ------------------------------------------------------------------ */
/* Rate limiting                                                       */
/* ------------------------------------------------------------------ */

function rateLimited(retryAfterSeconds: number, message: string): DomainError {
  return new DomainError('rate_limited', message, { details: { retryAfterSeconds } })
}

/** `Retry-After` value for a window: at least one second, rounded up. */
export function retryAfterSecondsFor(windowMs: number): number {
  return Math.max(1, Math.ceil(windowMs / 1000))
}

/**
 * Consume one unit of an IP-keyed budget (docs/CONTRACTS.md §1).
 *
 * The route layer owns the *key* (IP / codeId); the domain owns the decision to
 * limit at all (§9.5). `rateLimiter` is mandatory: `createApp` refuses to start
 * without it (§12.9), so a silently unlimited server is impossible.
 */
export async function enforceRateLimit(
  ctx: DomainContext,
  clock: Clock,
  input: { bucket: string; key: string; limit: number; windowMs: number; message: string },
): Promise<void> {
  const limiter = ctx.rateLimiter
  if (limiter === undefined) {
    throw new Error('rateLimiter is not configured (createApp must refuse to start)')
  }
  void clock
  const allowed = await limiter.consume(input.bucket, input.key, input.limit, input.windowMs)
  if (!allowed) {
    throw rateLimited(retryAfterSecondsFor(input.windowMs), input.message)
  }
}
