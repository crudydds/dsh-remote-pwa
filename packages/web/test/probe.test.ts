import { describe, expect, it, vi } from 'vitest'

import { PROBE_TIMEOUT_MS, formatHostUrl, probeHost, probeUrl } from '../src/probe.ts'

/** A globally routed-looking address; what the host reports over the API (§15). */
const IPV6 = '2001:db8:0:1::25'

function neverSettles(): Promise<Response> {
  return new Promise<Response>(() => {})
}

describe('formatHostUrl', () => {
  it('wraps the IPv6 literal in brackets and keeps the port', () => {
    expect(formatHostUrl({ ipv6: IPV6, port: 3080 })).toBe('https://[2001:db8:0:1::25]:3080/')
  })

  it('does not add a second pair of brackets to an already bracketed address', () => {
    expect(formatHostUrl({ ipv6: '[2001:db8:0:1::25]', port: 3080 })).toBe(
      'https://[2001:db8:0:1::25]:3080/',
    )
    expect(formatHostUrl({ ipv6: '[::1]', port: 8443 })).toBe('https://[::1]:8443/')
  })

  it('rejects zone-scoped addresses instead of emitting [[…]] or an invalid URL', () => {
    // The WHATWG URL parser rejects `%zone` host suffixes (shared IPv6AddressSchema
    // rejects them too), so a link-local address with a zone is not dialable at all.
    expect(formatHostUrl({ ipv6: 'fe80::1%en0', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: '[fe80::1%en0]', port: 3080 })).toBeNull()
  })

  it('lets the URL parser drop the default port 443', () => {
    expect(formatHostUrl({ ipv6: 'fd00::1', port: 443 })).toBe('https://[fd00::1]/')
    expect(formatHostUrl({ ipv6: 'fd00::1', port: 8443 })).toBe('https://[fd00::1]:8443/')
  })

  it('returns null for a missing address or a missing/invalid port', () => {
    expect(formatHostUrl({ ipv6: null, port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: '', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: '   ', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: IPV6, port: null })).toBeNull()
    expect(formatHostUrl({ ipv6: IPV6 })).toBeNull()
    expect(formatHostUrl({ ipv6: IPV6, port: 0 })).toBeNull()
    expect(formatHostUrl({ ipv6: IPV6, port: 65_536 })).toBeNull()
    expect(formatHostUrl({ ipv6: IPV6, port: 30.5 })).toBeNull()
  })

  it('returns null for input that is not an IPv6 literal', () => {
    expect(formatHostUrl({ ipv6: 'not-an-ip', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: '1.2.3.4', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: '[[::1]]', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: '::1]:443/evil', port: 3080 })).toBeNull()
    expect(formatHostUrl({ ipv6: 'example.com', port: 3080 })).toBeNull()
  })
})

describe('probeUrl', () => {
  it('builds https://[<ipv6>]:<port>/ and refuses a missing address or port', () => {
    expect(probeUrl({ fqdn: 'abcdef.dsh.example.com', ipv6: IPV6, port: 3080 })).toBe(
      'https://[2001:db8:0:1::25]:3080/',
    )
    expect(probeUrl({ fqdn: 'abcdef.dsh.example.com', ipv6: null, port: 3080 })).toBeNull()
    expect(probeUrl({ fqdn: 'abcdef.dsh.example.com', ipv6: IPV6, port: null })).toBeNull()
    expect(probeUrl({ fqdn: 'abcdef.dsh.example.com', ipv6: IPV6 })).toBeNull()
  })

  it('never uses the fqdn for the connection (§15.1: display name only)', () => {
    expect(probeUrl({ fqdn: 'abcdef.dsh.example.com', ipv6: IPV6, port: 443 })).toBe(
      'https://[2001:db8:0:1::25]/',
    )
  })
})

describe('probeHost', () => {
  it('returns reachable with the measured latency', async () => {
    const times = [1000, 1042]
    const result = await probeHost({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: IPV6,
      port: 3080,
      now: () => times.shift() ?? 1042,
      fetchImpl: (async () => new Response(null, { status: 200 })) as typeof fetch,
    })

    expect(result).toEqual({ status: 'reachable', latencyMs: 42 })
  })

  it('requests the bracketed IPv6 URL', async () => {
    let requested: string | undefined
    await probeHost({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: IPV6,
      port: 3080,
      fetchImpl: (async (input: RequestInfo | URL) => {
        requested = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        return new Response(null, { status: 200 })
      }) as typeof fetch,
    })

    expect(requested).toBe('https://[2001:db8:0:1::25]:3080/')
  })

  it('uses a no-cors, no-store request with an abort signal', async () => {
    let captured: RequestInit | undefined
    await probeHost({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: IPV6,
      port: 3080,
      fetchImpl: (async (_input: RequestInfo | URL, init?: RequestInit) => {
        captured = init
        return new Response(null, { status: 200 })
      }) as typeof fetch,
    })

    expect(captured?.mode).toBe('no-cors')
    expect(captured?.cache).toBe('no-store')
    expect(captured?.credentials).toBe('omit')
    expect(captured?.signal).toBeInstanceOf(AbortSignal)
  })

  it('returns unreachable when the network request fails', async () => {
    const result = await probeHost({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: IPV6,
      port: 3080,
      fetchImpl: (async () => {
        throw new TypeError('Failed to fetch')
      }) as typeof fetch,
    })

    expect(result).toEqual({ status: 'unreachable', reason: 'network' })
  })

  it('returns timeout after 8 seconds', async () => {
    vi.useFakeTimers()
    try {
      const pending = probeHost({
        fqdn: 'abcdef.dsh.example.com',
        ipv6: IPV6,
        port: 3080,
        fetchImpl: (async () => neverSettles()) as unknown as typeof fetch,
      })
      await vi.advanceTimersByTimeAsync(PROBE_TIMEOUT_MS)
      await expect(pending).resolves.toEqual({ status: 'timeout' })
    } finally {
      vi.useRealTimers()
    }
  })

  it('does not probe without a port', async () => {
    let called = false
    const result = await probeHost({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: IPV6,
      port: null,
      fetchImpl: (async () => {
        called = true
        return new Response(null, { status: 200 })
      }) as typeof fetch,
    })

    expect(result).toEqual({ status: 'unreachable', reason: 'missing_port' })
    expect(called).toBe(false)
  })

  it('does not probe while the host has not reported an address', async () => {
    let called = false
    const result = await probeHost({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: null,
      port: 3080,
      fetchImpl: (async () => {
        called = true
        return new Response(null, { status: 200 })
      }) as typeof fetch,
    })

    expect(result).toEqual({ status: 'unreachable', reason: 'missing_port' })
    expect(called).toBe(false)
  })
})
