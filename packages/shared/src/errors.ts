import { z } from 'zod'

/**
 * Error codes from docs/CONTRACTS.md §1.
 *
 * Every error response has the shape `{ error: { code, message, details? } }`.
 */
export const ERROR_CODES = [
  'invalid_request',
  'unauthorized',
  'forbidden',
  'not_found',
  'conflict',
  'rate_limited',
  'expired',
  'invalid_signature',
  'invalid_invite',
  'probe_unavailable',
  'internal',
] as const

export const ErrorCodeSchema = z.enum(ERROR_CODES)

export type ErrorCode = z.infer<typeof ErrorCodeSchema>

export const ErrorBodySchema = z.object({
  code: ErrorCodeSchema,
  message: z.string(),
  details: z.unknown().optional(),
})

export type ErrorBody = z.infer<typeof ErrorBodySchema>

/** Full error response body: `{ error: { code, message, details? } }`. */
export const ApiErrorSchema = z.object({
  error: ErrorBodySchema,
})

export type ApiError = z.infer<typeof ApiErrorSchema>

/** True when `value` is one of the known contract error codes. */
export function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === 'string' && (ERROR_CODES as readonly string[]).includes(value)
}
