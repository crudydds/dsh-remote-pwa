/**
 * Bootstrap link parsing and automatic session recovery (docs/CONTRACTS.md §16.4).
 *
 * The plugin publishes the launch token as a QR / copy link:
 *
 *   `<PUBLIC_URL>/app/#bootstrap=<hostId>.<token>`
 *
 * The payload lives in the **fragment**, so it never reaches the server log. The
 * host id is a UUID (it contains `-`) and the token is base64url (it contains
 * `-` and `_`, but no `.`), so the pair is split on the **first** `.` only.
 *
 * Recovery: the DSH launch token is a process-level bearer credential. When the
 * host's IPv6 address changes the old cookie is invalid (the cookie is bound to
 * the authority), but the *same* token still works as long as the host process
 * did not restart — so the phone re-opens the host with `?token=<token>` and the
 * host mints a fresh cookie (§16.0).
 */
import { formatHostUrl, type HostUrlTarget } from './probe.js'

/** Fragment key used by the plugin's "备用启动链接" (§16.3). */
export const BOOTSTRAP_FRAGMENT_KEY = 'bootstrap'

/**
 * A parsed bootstrap payload.
 *
 * `hostId` is the UUID of the host the token belongs to; `token` is the opaque
 * DSH launch token.
 */
export interface BootstrapPayload {
  readonly hostId: string
  readonly token: string
}

export type BootstrapParseFailure =
  | 'empty'
  | 'missing-host-id'
  | 'missing-token'
  | 'malformed'

export type BootstrapParseResult =
  | { readonly ok: true; readonly payload: BootstrapPayload }
  | { readonly ok: false; readonly reason: BootstrapParseFailure }

/** Chinese text for every parse failure, shown next to the paste field. */
export const BOOTSTRAP_PARSE_MESSAGES: Readonly<Record<BootstrapParseFailure, string>> = {
  empty: '链接里没有启动令牌，请重新扫描电脑上的二维码',
  'missing-host-id': '链接里缺少主机 ID，请重新扫描电脑上的二维码',
  'missing-token': '链接里缺少启动令牌，请重新扫描电脑上的二维码',
  malformed: '启动链接格式不正确，应为 #bootstrap=<主机ID>.<令牌>',
}

/**
 * Extract the raw `bootstrap=` value from a URL fragment.
 *
 * Accepts a bare fragment (`bootstrap=host.token`), a fragment with a leading
 * `#` (`#bootstrap=host.token`) or a full URL (`https://…/app/#bootstrap=…`).
 */
export function extractBootstrapFragmentValue(fragment: string): string | null {
  let raw = fragment.trim()
  if (raw === '') return null
  if (raw.startsWith('#')) raw = raw.slice(1)
  // A full URL was pasted: keep only its fragment.
  if (raw.includes('#')) raw = raw.slice(raw.lastIndexOf('#') + 1)
  const params = new URLSearchParams(raw)
  const value = params.get(BOOTSTRAP_FRAGMENT_KEY)
  if (value === null) return null
  return value.trim()
}

/**
 * Parse `bootstrap=<hostId>.<token>`.
 *
 * The pair is split on the **first** `.`: everything before it is the host id,
 * everything after it is the token. A token never contains a `.`, so this stays
 * correct even if the value carries additional dots.
 */
export function parseBootstrapPayload(value: string | null): BootstrapParseResult {
  if (value === null) return { ok: false, reason: 'empty' }
  const trimmed = value.trim()
  if (trimmed === '') return { ok: false, reason: 'empty' }
  const separator = trimmed.indexOf('.')
  if (separator === -1) return { ok: false, reason: 'missing-host-id' }
  const hostId = trimmed.slice(0, separator).trim()
  const token = trimmed.slice(separator + 1).trim()
  if (hostId === '') return { ok: false, reason: 'missing-host-id' }
  if (token === '') return { ok: false, reason: 'missing-token' }
  return { ok: true, payload: { hostId, token } }
}

/** Parse the fragment of a URL (or a raw fragment string) in one step. */
export function parseBootstrapFragment(fragment: string): BootstrapParseResult {
  return parseBootstrapPayload(extractBootstrapFragmentValue(fragment))
}

/**
 * Build the URL used to open a host.
 *
 * With a token the query carries it (`?token=…`) because the DSH token exchange
 * only answers on `pathname === '/'`; the token must therefore sit **before** the
 * fragment, never inside it.
 */
export function buildHostOpenUrl(
  target: HostUrlTarget,
  token?: string | null,
): string | null {
  const base = formatHostUrl(target)
  if (base === null) return null
  if (token === undefined || token === null || token.trim() === '') return base
  return `${base}?token=${encodeURIComponent(token)}`
}

/** What the phone remembers about a host between sessions. */
export interface HostAddressMemory {
  /** The IPv6 address used the last time the host was opened. */
  readonly ipv6: string | null
}

/**
 * Why the phone wants a fresh launch token (§16.4).
 *
 * `address-changed` — the host reported a different IPv6 address, so the cookie
 * minted for the old authority no longer applies.
 * `unauthorized` — the session was rejected (401), so a new cookie is needed.
 */
export type RecoveryReason = 'address-changed' | 'unauthorized'

export interface RecoveryDecision {
  /** `true` when the phone should open the host with `?token=`. */
  readonly useToken: boolean
  readonly reason: RecoveryReason | null
}

/**
 * Decide whether the open URL must carry the launch token.
 *
 * The token is used only when it is available *and* one of the recovery signals
 * fired. Without a token the phone opens the host normally (and falls back to
 * the owner-approval path when the host demands it).
 */
export function decideRecovery(
  options: {
    readonly token?: string | null
    readonly reason?: RecoveryReason | null
  } = {},
): RecoveryDecision {
  const reason = options.reason ?? null
  const token = options.token ?? null
  if (reason === null) return { useToken: false, reason: null }
  if (token === null || token.trim() === '') return { useToken: false, reason }
  return { useToken: true, reason }
}

/**
 * Detect an address change between the remembered address and the current one.
 *
 * The comparison ignores the brackets the server may or may not report, so
 * `[2001:db8::1]` and `2001:db8::1` are the same host.
 */
export function hasAddressChanged(
  remembered: HostAddressMemory | null,
  currentIpv6: string | null,
): boolean {
  if (remembered === null) return false
  const previous = normalizeAddress(remembered.ipv6)
  const current = normalizeAddress(currentIpv6)
  if (current === null) return false
  if (previous === null) return true
  return previous !== current
}

function normalizeAddress(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null
  let host = value.trim()
  if (host === '') return null
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1)
  return host === '' ? null : host.toLowerCase()
}

/**
 * Remove the bootstrap payload from the address bar once it was stored.
 *
 * The token must not stay visible (it would end up in screenshots and in the
 * browser history), so the fragment is rewritten away.
 *
 * @param history - the history to rewrite; `undefined` disables the rewrite.
 * @param href - the current URL; injected so the pages and the tests share one
 *   implementation.
 */
export function clearBootstrapFragment(
  history: History | undefined = globalThis.history,
  href: string | undefined = typeof window === 'undefined' ? undefined : window.location.href,
): void {
  if (history === undefined || href === undefined) return
  try {
    const url = new URL(href)
    if (!url.hash.includes(`${BOOTSTRAP_FRAGMENT_KEY}=`)) return
    url.hash = ''
    history.replaceState(null, '', url.pathname + url.search)
  } catch {
    // A missing or unusual location must never break the page.
  }
}
