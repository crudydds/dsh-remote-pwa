/**
 * `DNS_PROVIDER=none` — docs/CONTRACTS.md §15.3.
 *
 * The mode exists because hosts are reached over IPv6 directly, so the server
 * must be runnable with no DNS zone and no provider credentials while every
 * caller keeps the same `DnsProvider` surface.
 */

import { describe, expect, it } from 'vitest'

import { DNS_PROVIDER_NAMES, NullDnsProvider, createDnsProvider, parseDnsProviderName } from '../../src/dns/index.js'

const FQDN = 'abc234.dsh.example.com'

describe('DNS_PROVIDER=none', () => {
  it('is a documented provider name', () => {
    expect(DNS_PROVIDER_NAMES).toContain('none')
    expect(parseDnsProviderName('NONE')).toBe('none')
  })

  it('builds a NullDnsProvider without a base domain or credentials', () => {
    const provider = createDnsProvider({ DNS_PROVIDER: 'none' })
    expect(provider).toBeInstanceOf(NullDnsProvider)
    expect(provider.name).toBe('none')
  })

  it('resolves every write method as a no-op', async () => {
    const provider = new NullDnsProvider()
    await expect(provider.upsertAaaa(FQDN, '2001:4860:4860::8888', 60)).resolves.toBeUndefined()
    await expect(provider.deleteAaaa(FQDN)).resolves.toBeUndefined()
    await expect(provider.setTxt(FQDN, ['value'])).resolves.toBeUndefined()
    await expect(provider.clearTxt(FQDN)).resolves.toBeUndefined()
  })

  it('reports TXT as immediately visible with no nameservers', async () => {
    const provider = new NullDnsProvider()
    await expect(provider.waitForTxt(FQDN, ['value'], 5_000)).resolves.toBe(true)
    await expect(provider.waitForTxtReport(FQDN, ['value'], 5_000)).resolves.toEqual({
      visible: true,
      nameservers: [],
      perNameserver: {},
      missing: [],
    })
  })
})
