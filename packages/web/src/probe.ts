/**
 * Phone-side reachability self-check (docs/ARCHITECTURE.md §4).
 *
 * A `no-cors` request cannot read a response, but it still performs DNS + TCP + TLS
 * and resolves once the request completes: success therefore means "this phone's
 * current network can reach the host". Failures and timeouts are reported separately
 * so the UI can show three distinct outcomes.
 */

export const PROBE_TIMEOUT_MS = 8000

/** Shown wherever a host has not reported a dialable address (§15.5). */
export const HOST_ADDRESS_MISSING_TEXT = '主机尚未上报地址'

export interface ProbeTarget {
  /** Stable identity / display name only; never used for the connection (§15.1). */
  readonly fqdn: string
  /** The dialled address; `null` until the host reports one. */
  readonly ipv6: string | null
  readonly port?: number | null
}

export type ProbeOutcome =
  | { readonly status: 'reachable'; readonly latencyMs: number }
  | { readonly status: 'unreachable'; readonly reason: 'network' | 'missing_port' }
  | { readonly status: 'timeout' }

export interface ProbeOptions extends ProbeTarget {
  readonly timeoutMs?: number
  readonly fetchImpl?: typeof fetch
  readonly now?: () => number
}

class ProbeTimeoutError extends Error {
  constructor() {
    super('probe timed out')
    this.name = 'ProbeTimeoutError'
  }
}

export interface HostUrlTarget {
  readonly ipv6: string | null
  readonly port?: number | null
}

/**
 * Strip one pair of surrounding brackets so a host that already reports `[::1]`
 * does not become `[[::1]]`. Returns `null` for anything unusable.
 */
function unbracketAddress(ipv6: string | null | undefined): string | null {
  if (typeof ipv6 !== 'string') return null
  const trimmed = ipv6.trim()
  if (trimmed === '') return null
  let host = trimmed
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1)
  if (host === '' || host.startsWith('[') || host.endsWith(']')) return null
  // Anything without a colon is not IPv6 (IPv4 literals are not dialled here, §15).
  if (!host.includes(':')) return null
  return host
}

/**
 * `https://[<ipv6>]:<port>/` — the only address form the phone dials (§15.5).
 *
 * Built and validated with the WHATWG `URL` parser so a malformed address can never
 * be interpolated into a string: invalid input returns `null`. Zone-scoped addresses
 * (`fe80::1%en0`) are rejected by that parser (zone IDs are not part of a URL host)
 * and therefore also yield `null`; the shared `IPv6AddressSchema` rejects them too.
 * A port of 443 is dropped by URL serialisation — the same URL, shorter text.
 */
export function formatHostUrl(target: HostUrlTarget): string | null {
  const host = unbracketAddress(target.ipv6)
  if (host === null) return null
  const port = target.port
  if (port === undefined || port === null) return null
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return null
  try {
    const url = new URL(`https://[${host}]:${String(port)}/`)
    // Interpolating an untrusted literal could smuggle `]:443/path` into the URL, so
    // require that the parse consumed the whole thing as host + port + root path.
    if (!url.hostname.startsWith('[') || !url.hostname.endsWith(']')) return null
    if (url.username !== '' || url.password !== '') return null
    if (url.pathname !== '/' || url.search !== '' || url.hash !== '') return null
    // `url.href` is the canonical form; it also drops the default `:443`.
    return url.href
  } catch {
    return null
  }
}

/** `https://[<ipv6>]:<port>/`, or `null` while the host has not reported an address. */
export function probeUrl(target: ProbeTarget): string | null {
  return formatHostUrl({ ipv6: target.ipv6, port: target.port })
}

export async function probeHost(options: ProbeOptions): Promise<ProbeOutcome> {
  const url = probeUrl(options)
  if (url === null) return { status: 'unreachable', reason: 'missing_port' }

  const timeoutMs = options.timeoutMs ?? PROBE_TIMEOUT_MS
  const now = options.now ?? (() => Date.now())
  const fetchImpl: typeof fetch = options.fetchImpl ?? ((input, init) => fetch(input, init))
  const controller = new AbortController()
  const startedAt = now()

  let timedOut = false
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      timedOut = true
      controller.abort()
      reject(new ProbeTimeoutError())
    }, timeoutMs)
  })

  const request = fetchImpl(url, {
    mode: 'no-cors',
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'follow',
    signal: controller.signal,
  })
  // The race settles on timeout; make sure a later abort rejection is not unhandled.
  request.catch(() => {})

  try {
    await Promise.race([request, timeoutPromise])
    return { status: 'reachable', latencyMs: Math.max(0, Math.round(now() - startedAt)) }
  } catch (error) {
    if (timedOut || error instanceof ProbeTimeoutError) return { status: 'timeout' }
    return { status: 'unreachable', reason: 'network' }
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}
