import { describe, expect, it } from 'vitest'
import {
  AliyunDnsProvider,
  DNS_PROVIDER_NAMES,
  DnspodDnsProvider,
  FakeDnsProvider,
  createDnsProvider,
  parseDnsProviderName,
} from '../../src/dns/index.js'

/**
 * Factory wiring for `DNS_PROVIDER` (docs/CONTRACTS.md §7).
 *
 * An unset provider is an error on purpose: silently falling back to the fake
 * would make a production server hand out hostnames that resolve nowhere.
 */

const FAKE_ENV = { DNS_PROVIDER: 'fake' } as const
const BASE = {
  DSH_BASE_DOMAIN: 'dsh.example.com',
  ALIYUN_ACCESS_KEY_ID: 'AKID',
  ALIYUN_ACCESS_KEY_SECRET: 'SECRET',
  DNSPOD_SECRET_ID: 'AKID',
  DNSPOD_SECRET_KEY: 'SECRET',
} as const

describe('parseDnsProviderName', () => {
  it('accepts the documented names, case-insensitively', () => {
    for (const name of DNS_PROVIDER_NAMES) {
      expect(parseDnsProviderName(name)).toBe(name)
      expect(parseDnsProviderName(` ${name.toUpperCase()} `)).toBe(name)
    }
  })

  it('rejects a missing value with an actionable message', () => {
    expect(() => parseDnsProviderName(undefined)).toThrow(/DNS_PROVIDER is required/)
    expect(() => parseDnsProviderName('')).toThrow(/DNS_PROVIDER is required/)
  })

  it('rejects an unknown provider', () => {
    expect(() => parseDnsProviderName('route53')).toThrow(/unknown DNS_PROVIDER/)
  })
})

describe('createDnsProvider', () => {
  it('builds the fake without credentials or a base domain', () => {
    const provider = createDnsProvider(FAKE_ENV)
    expect(provider).toBeInstanceOf(FakeDnsProvider)
    expect(provider.name).toBe('fake')
  })

  it('passes fake options through', async () => {
    const provider = createDnsProvider(
      { DNS_PROVIDER: 'fake' },
      { fake: { records: [{ fqdn: 'abc.dsh.example.com', aaaa: '2001:4860:4860::8888' }] } },
    )
    expect(provider).toBeInstanceOf(FakeDnsProvider)
    await expect(
      (provider as FakeDnsProvider).snapshot('abc.dsh.example.com').aaaa,
    ).toBe('2001:4860:4860::8888')
  })

  it('builds the Aliyun provider from env', () => {
    const provider = createDnsProvider({ DNS_PROVIDER: 'aliyun', ...BASE })
    expect(provider).toBeInstanceOf(AliyunDnsProvider)
    expect(provider.name).toBe('aliyun')
  })

  it('builds the DNSPod provider from env', () => {
    const provider = createDnsProvider({ DNS_PROVIDER: 'dnspod', ...BASE })
    expect(provider).toBeInstanceOf(DnspodDnsProvider)
    expect(provider.name).toBe('dnspod')
  })

  it('requires a base domain for real providers', () => {
    expect(() =>
      createDnsProvider({
        DNS_PROVIDER: 'aliyun',
        ALIYUN_ACCESS_KEY_ID: 'AKID',
        ALIYUN_ACCESS_KEY_SECRET: 'SECRET',
      }),
    ).toThrow(/DSH_BASE_DOMAIN is required/)
  })

  it('requires credentials for real providers', () => {
    expect(() => createDnsProvider({ DNS_PROVIDER: 'aliyun', DSH_BASE_DOMAIN: 'dsh.example.com' })).toThrow(
      /ALIYUN_ACCESS_KEY_ID is required/,
    )
    expect(() => createDnsProvider({ DNS_PROVIDER: 'dnspod', DSH_BASE_DOMAIN: 'dsh.example.com' })).toThrow(
      /DNSPOD_SECRET_ID is required/,
    )
  })

  it('throws DnsProviderError with invalid_request for misconfiguration', () => {
    expect(() => createDnsProvider({ DNS_PROVIDER: 'nope' })).toThrow(
      expect.objectContaining({ name: 'DnsProviderError', code: 'invalid_request' }),
    )
  })
})
