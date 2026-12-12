/**
 * Wire-format helpers shared by both signing schemes.
 *
 * Aliyun RPC (signature v1) and Tencent Cloud (TC3-HMAC-SHA256) both define
 * percent-encoding as RFC 3986 over the unreserved set `A-Z a-z 0-9 - _ . ~`.
 * That is *stricter* than `encodeURIComponent`, which leaves `! ' ( ) *`
 * unescaped — so customers named `it's` or an ACME value containing `*` would
 * otherwise produce a different string than the server recomputes. Everything
 * here is intentionally byte-exact and covered by fixed-vector tests.
 */

const EXTRA_UNRESERVED = /[!'()*]/g

/**
 * RFC 3986 percent-encoding: unreserved characters pass through, everything
 * else becomes uppercase `%XX` over UTF-8 bytes.
 *
 * Space becomes `%20` (never `+`), `~` stays literal, `*` becomes `%2A`.
 */
export function percentEncode(value: string): string {
  return encodeURIComponent(value).replace(
    EXTRA_UNRESERVED,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  )
}

/**
 * Canonical query string: keys sorted ASCII-ascending, both sides encoded,
 * joined with `&`. Used for both the Aliyun canonicalized query and the TC3
 * canonical query string.
 */
export function canonicalQueryString(params: Readonly<Record<string, string>>): string {
  return Object.keys(params)
    .sort()
    .map((key) => `${percentEncode(key)}=${percentEncode(params[key] ?? '')}`)
    .join('&')
}

/** `2026-12-10T13:46:25Z` — Aliyun's `Timestamp` (UTC, seconds, no millis). */
export function isoUtcSecond(epochMs: number): string {
  return new Date(epochMs).toISOString().replace(/\.\d{3}Z$/, 'Z')
}

/** `2026-12-10` — TC3 credential-scope date (UTC, derived from the timestamp). */
export function utcDateStamp(epochMs: number): string {
  return new Date(epochMs).toISOString().slice(0, 10)
}

/** Unix seconds, the form TC3 signs (`X-TC-Timestamp`). */
export function unixSeconds(epochMs: number): number {
  return Math.floor(epochMs / 1000)
}
