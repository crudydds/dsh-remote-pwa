/**
 * HTTP error mapping and body/response plumbing.
 *
 * docs/CONTRACTS.md §9.6: a `DomainError` keeps its contract code and is mapped
 * to a status here; anything else becomes `500 internal` with a fixed message,
 * while the full error goes to the log. The original message of an unexpected
 * error must never reach the client (it can contain SQL, file paths, tokens).
 */

import type { FastifyReply, FastifyRequest } from 'fastify'
import type { z } from 'zod'

import { ApiErrorSchema, ErrorCodeSchema, type ApiError, type ErrorCode } from '@dsh-link/shared'

import { DomainError, isDomainError } from '../domain/index.js'

/** Contract §1 error code → HTTP status (docs/CONTRACTS.md §9.6). */
export const ERROR_STATUS: Readonly<Record<ErrorCode, number>> = {
  invalid_request: 400,
  // A bad invite code is a malformed credential, not a failed authentication:
  // the caller has not proven anything yet, so 400 keeps it out of the session
  // expiry path. Contract §9.6 allows "400/401 by semantics".
  invalid_invite: 400,
  // Signature / attestation / assertion failures are authentication failures.
  invalid_signature: 401,
  unauthorized: 401,
  forbidden: 403,
  not_found: 404,
  conflict: 409,
  expired: 410,
  rate_limited: 429,
  probe_unavailable: 503,
  internal: 500,
}

/** The message returned for an unexpected error; intentionally generic. */
export const INTERNAL_ERROR_MESSAGE = 'internal server error'

/** The wire shape of an error body. */
export interface ErrorPayload extends ApiError {
  error: { code: ErrorCode; message: string; details?: unknown }
}

/** Read `details.retryAfterSeconds` from a throttled `DomainError`. */
export function retryAfterSecondsOf(error: DomainError): number | undefined {
  const details = error.details as { retryAfterSeconds?: unknown } | undefined
  const value = details?.retryAfterSeconds
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.ceil(value)
    : undefined
}

/** A `DomainError` with an HTTP-mappable code. */
export function httpError(
  code: ErrorCode,
  message: string,
  details?: unknown,
): DomainError {
  return new DomainError(code, message, details === undefined ? {} : { details })
}

/** Throw a 403 "step-up required" so the client knows to run a Passkey assertion. */
export function stepUpRequired(): never {
  throw new DomainError('forbidden', 'step-up authentication required', {
    details: { stepup: true },
  })
}

/**
 * Turn a thrown value into an error payload + status.
 *
 * Fastify's own client errors (`FST_ERR_*` with a 4xx status) keep their status
 * and map to `invalid_request` with a generic message; everything unexpected is
 * a 500 whose body never carries the original message.
 */
export function mapError(error: unknown): { status: number; body: ErrorPayload } {
  if (isDomainError(error)) {
    const status = ERROR_STATUS[error.code] ?? 500
    const body: ErrorPayload = {
      error: {
        code: error.code,
        message: error.message,
      },
    }
    if (error.details !== undefined) body.error.details = error.details
    return { status, body }
  }

  const fastifyStatus = readFastifyStatus(error)
  if (fastifyStatus !== null && fastifyStatus >= 400 && fastifyStatus < 500) {
    return {
      status: fastifyStatus,
      body: { error: { code: 'invalid_request', message: 'invalid request' } },
    }
  }

  return {
    status: 500,
    body: { error: { code: 'internal', message: INTERNAL_ERROR_MESSAGE } },
  }
}

function readFastifyStatus(error: unknown): number | null {
  if (typeof error !== 'object' || error === null) return null
  const candidate = error as { statusCode?: unknown; code?: unknown }
  const code = typeof candidate.code === 'string' ? candidate.code : ''
  if (!code.startsWith('FST_ERR_')) return null
  return typeof candidate.statusCode === 'number' ? candidate.statusCode : null
}

/** A redacted description of a thrown value, for the log only. */
export interface ErrorLogEntry {
  code: string
  message: string
  stack?: string
  status: number
}

/** Describe an error for logging (full detail, never sent to the client). */
export function describeErrorForLog(error: unknown, status: number): ErrorLogEntry {
  if (error instanceof Error) {
    const entry: ErrorLogEntry = {
      code: isDomainError(error) ? error.code : (error.name || 'Error'),
      message: error.message,
      status,
    }
    if (error.stack !== undefined) entry.stack = error.stack
    return entry
  }
  return { code: 'unknown', message: String(error), status }
}

/**
 * Parse a request body with the endpoint schema.
 *
 * A failing parse is a client error, so it becomes `invalid_request` with the
 * zod issue list in `details` (the phone UI shows the first message).
 */
export function parseBody<S extends z.ZodType>(schema: S, body: unknown): z.output<S> {
  const parsed = schema.safeParse(body ?? {})
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => ({
      path: issue.path.join('.'),
      message: issue.message,
    }))
    throw new DomainError('invalid_request', issues[0]?.message ?? 'invalid request body', {
      details: { issues },
    })
  }
  return parsed.data
}

/**
 * Serialize a response through its shared schema (docs/TASKS.md T4: "响应体全部
 * 经 shared schema 序列化").
 *
 * A schema mismatch is a server bug, so it is an `internal` error: better a 500
 * than a body the client cannot parse.
 */
export function sendParsed<S extends z.ZodType>(
  reply: FastifyReply,
  schema: S,
  payload: unknown,
): void {
  const parsed = schema.safeParse(payload)
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`)
    throw new DomainError('internal', `response does not match its schema (${issues.join('; ')})`)
  }
  void reply.send(parsed.data)
}

/** Read the client IP, honouring Fastify's `trustProxy` configuration. */
export function clientIpOf(request: FastifyRequest): string {
  return request.ip
}

/** Read a required path parameter. */
export function pathParam(request: FastifyRequest, name: string): string {
  const params = request.params as Record<string, unknown> | undefined
  const value = params?.[name]
  if (typeof value !== 'string' || value.length === 0) {
    throw new DomainError('invalid_request', `missing path parameter ${name}`)
  }
  return value
}

/** The exact body shape the contract allows on the wire. */
export const WIRE_ERROR_SCHEMA = ApiErrorSchema
export const WIRE_ERROR_CODES = ErrorCodeSchema
