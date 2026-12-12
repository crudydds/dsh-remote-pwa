/**
 * Secret scrubbing for everything the Host writes to its log.
 *
 * The HTTP half never echoes an underlying exception any more (`remote.ts`
 * answers a fixed message per code), so the log is the only place the detail
 * survives — and the log is exactly the wrong place for a bearer token, a
 * device grant or a rotated browser-session secret that a URL, a fetch error or
 * a stack frame happened to carry. Three shapes are scrubbed:
 *
 * 1. `Bearer <credential>` authorization values;
 * 2. the value of a token-shaped parameter (`token=`, `secret=`, …), which is how
 *    the device token travels in a URL and how a rotated session secret is
 *    usually pasted into an error;
 * 3. any unpadded base64url run of key length — the registration token, the
 *    device token and the 32-byte browser-session secret are all emitted that
 *    way by this repository.
 */

/** Shortest base64url run treated as key material (32 chars ≈ 24 bytes, below every real key). */
const MIN_SECRET_LENGTH = 32

/** `token=`, `secret=`, `password=` … and their snake_case variants. */
const SENSITIVE_PARAMETER =
  /\b(token|access_token|refresh_token|id_token|device_token|session_token|secret|client_secret|password|authorization|code)\s*=\s*[^&#;\s"'\\]+/gi

/** `Bearer <credential>` in an authorization header or a serialized error. */
const BEARER = /\b(bearer)\s+[\w.~+/=-]{8,}/gi

/** An unpadded base64url run of key length. */
const TOKEN_LIKE = /[A-Za-z0-9_-]{32,}/g

const REDACTED = '[redacted]'

/**
 * Remove every token-shaped fragment from one log line.
 *
 * Idempotent: scrubbing an already scrubbed line changes nothing, which matters
 * because the same message can pass through `routeError()` and then through the
 * route handler's logger call.
 *
 * @param text - free-form message about to reach the logger.
 * @returns the message with credentials replaced by `[redacted]`.
 */
export function scrubSecrets(text: string): string {
  return text
    .replace(BEARER, (_match, scheme: string) => `${String(scheme)} ${REDACTED}`)
    .replace(SENSITIVE_PARAMETER, (_match, name: string) => `${String(name)}=${REDACTED}`)
    .replace(TOKEN_LIKE, (match) => (match.length >= MIN_SECRET_LENGTH ? REDACTED : match))
}
