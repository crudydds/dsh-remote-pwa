import { describe, expect, it } from 'vitest'

import {
  BOOTSTRAP_PARSE_MESSAGES,
  buildHostOpenUrl,
  decideRecovery,
  extractBootstrapFragmentValue,
  hasAddressChanged,
  parseBootstrapFragment,
  parseBootstrapPayload,
} from '../src/bootstrap-link.ts'

const HOST_ID = '11111111-1111-4111-8111-111111111111'
const TOKEN = 'aB3-_xYz09'

describe('parseBootstrapPayload', () => {
  it('splits host id and token on the first dot', () => {
    const result = parseBootstrapPayload(`${HOST_ID}.${TOKEN}`)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.payload).toEqual({ hostId: HOST_ID, token: TOKEN })
  })

  it('keeps a token that itself contains no dot but accepts extra dots after it', () => {
    const result = parseBootstrapPayload(`${HOST_ID}.${TOKEN}.extra`)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.payload.hostId).toBe(HOST_ID)
    expect(result.payload.token).toBe(`${TOKEN}.extra`)
  })

  it('rejects a missing token', () => {
    const result = parseBootstrapPayload(`${HOST_ID}.`)
    expect(result).toEqual({ ok: false, reason: 'missing-token' })
  })

  it('rejects a missing host id', () => {
    const result = parseBootstrapPayload(`.${TOKEN}`)
    expect(result).toEqual({ ok: false, reason: 'missing-host-id' })
  })

  it('rejects an empty payload', () => {
    expect(parseBootstrapPayload('')).toEqual({ ok: false, reason: 'empty' })
    expect(parseBootstrapPayload('   ')).toEqual({ ok: false, reason: 'empty' })
    expect(parseBootstrapPayload(null)).toEqual({ ok: false, reason: 'empty' })
  })

  it('rejects a payload without any dot', () => {
    expect(parseBootstrapPayload(HOST_ID)).toEqual({ ok: false, reason: 'missing-host-id' })
  })

  it('has a Chinese message for every failure', () => {
    for (const reason of Object.keys(BOOTSTRAP_PARSE_MESSAGES)) {
      expect(BOOTSTRAP_PARSE_MESSAGES[reason as keyof typeof BOOTSTRAP_PARSE_MESSAGES]).not.toBe('')
    }
  })
})

describe('extractBootstrapFragmentValue', () => {
  it('reads the value from a bare fragment', () => {
    expect(extractBootstrapFragmentValue(`bootstrap=${HOST_ID}.${TOKEN}`)).toBe(`${HOST_ID}.${TOKEN}`)
  })

  it('reads the value from a fragment with a leading hash', () => {
    expect(extractBootstrapFragmentValue(`#bootstrap=${HOST_ID}.${TOKEN}`)).toBe(`${HOST_ID}.${TOKEN}`)
  })

  it('reads the value from a full URL', () => {
    expect(
      extractBootstrapFragmentValue(`https://dsh.example.com/app/#bootstrap=${HOST_ID}.${TOKEN}`),
    ).toBe(`${HOST_ID}.${TOKEN}`)
  })

  it('returns null when the fragment carries no bootstrap payload', () => {
    expect(extractBootstrapFragmentValue('')).toBeNull()
    expect(extractBootstrapFragmentValue('#other=1')).toBeNull()
  })
})

describe('parseBootstrapFragment', () => {
  it('parses the QR link format from the plugin', () => {
    const result = parseBootstrapFragment(`#bootstrap=${HOST_ID}.${TOKEN}`)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.payload).toEqual({ hostId: HOST_ID, token: TOKEN })
  })

  it('reports the empty case for an empty fragment', () => {
    expect(parseBootstrapFragment('')).toEqual({ ok: false, reason: 'empty' })
  })

  it('reports the empty case for a fragment without the bootstrap key', () => {
    expect(parseBootstrapFragment('#something=else')).toEqual({ ok: false, reason: 'empty' })
  })

  it('reports the missing-token case', () => {
    expect(parseBootstrapFragment(`#bootstrap=${HOST_ID}.`)).toEqual({
      ok: false,
      reason: 'missing-token',
    })
  })

  it('reports the missing-host-id case', () => {
    expect(parseBootstrapFragment(`#bootstrap=.${TOKEN}`)).toEqual({
      ok: false,
      reason: 'missing-host-id',
    })
  })
})

describe('buildHostOpenUrl', () => {
  it('builds the plain host URL when no token is given', () => {
    expect(buildHostOpenUrl({ ipv6: '2001:db8:0:1::25', port: 3080 })).toBe(
      'https://[2001:db8:0:1::25]:3080/',
    )
  })

  it('puts the token in the query of the root path, never in the fragment', () => {
    const url = buildHostOpenUrl({ ipv6: '2001:db8:0:1::25', port: 3080 }, TOKEN)
    expect(url).toBe(`https://[2001:db8:0:1::25]:3080/?token=${TOKEN}`)
    expect(url).not.toContain('#')
    const parsed = new URL(url as string)
    expect(parsed.pathname).toBe('/')
    expect(parsed.searchParams.get('token')).toBe(TOKEN)
  })

  it('percent-encodes the token', () => {
    const url = buildHostOpenUrl({ ipv6: '2001:db8:0:1::25', port: 3080 }, 'a b&c=d')
    expect(url).toBe('https://[2001:db8:0:1::25]:3080/?token=a%20b%26c%3Dd')
    expect(new URL(url as string).searchParams.get('token')).toBe('a b&c=d')
  })

  it('returns null when the host has no usable address', () => {
    expect(buildHostOpenUrl({ ipv6: null, port: 3080 }, TOKEN)).toBeNull()
    expect(buildHostOpenUrl({ ipv6: '2001:db8::1', port: null }, TOKEN)).toBeNull()
  })
})

describe('decideRecovery', () => {
  it('does not use a token without a recovery signal', () => {
    expect(decideRecovery({ token: TOKEN })).toEqual({ useToken: false, reason: null })
  })

  it('uses the token when the address changed', () => {
    expect(decideRecovery({ token: TOKEN, reason: 'address-changed' })).toEqual({
      useToken: true,
      reason: 'address-changed',
    })
  })

  it('uses the token when the session was unauthorized', () => {
    expect(decideRecovery({ token: TOKEN, reason: 'unauthorized' })).toEqual({
      useToken: true,
      reason: 'unauthorized',
    })
  })

  it('falls back to a plain open without a token', () => {
    expect(decideRecovery({ token: null, reason: 'address-changed' })).toEqual({
      useToken: false,
      reason: 'address-changed',
    })
    expect(decideRecovery({ token: '   ', reason: 'unauthorized' })).toEqual({
      useToken: false,
      reason: 'unauthorized',
    })
  })
})

describe('hasAddressChanged', () => {
  it('is false without a remembered address', () => {
    expect(hasAddressChanged(null, '2001:db8::1')).toBe(false)
  })

  it('is false for the same address', () => {
    expect(hasAddressChanged({ ipv6: '2001:db8::1' }, '2001:db8::1')).toBe(false)
  })

  it('ignores brackets and case', () => {
    expect(hasAddressChanged({ ipv6: '[2001:DB8::1]' }, '2001:db8::1')).toBe(false)
  })

  it('is true for a different address', () => {
    expect(hasAddressChanged({ ipv6: '2001:db8::1' }, '2001:db8::2')).toBe(true)
  })

  it('is true when the host only now reported an address', () => {
    expect(hasAddressChanged({ ipv6: null }, '2001:db8::1')).toBe(true)
  })

  it('is false when the host currently has no address', () => {
    expect(hasAddressChanged({ ipv6: '2001:db8::1' }, null)).toBe(false)
  })
})
