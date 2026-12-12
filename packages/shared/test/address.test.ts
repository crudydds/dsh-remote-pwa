import { describe, expect, it } from 'vitest'
import {
  compareAddresses,
  isStableGlobalIPv6,
  rankStableAddresses,
  selectStableAddress,
  type NetAddress,
} from '../src/index.ts'

function address(overrides: Partial<NetAddress> & { address: string }): NetAddress {
  return {
    interface: 'en0',
    family: 'IPv6',
    temporary: false,
    deprecated: false,
    prefixLength: 64,
    ...overrides,
  }
}

const GLOBAL = address({ address: '2001:4860:4860::8888' })
const GLOBAL_LOWER = address({ address: '2001:4860:0000::1' })
const GLOBAL_OTHER_IFACE = address({ address: '2606:4700:4700::1111', interface: 'en1' })

const EXCLUDED: readonly { readonly label: string; readonly address: NetAddress }[] = [
  { label: 'temporary', address: address({ address: '2001:4860:4860::aaaa', temporary: true }) },
  { label: 'deprecated', address: address({ address: '2001:4860:4860::bbbb', deprecated: true }) },
  { label: 'ULA', address: address({ address: 'fd00::1' }) },
  { label: 'link-local', address: address({ address: 'fe80::1' }) },
  { label: 'loopback', address: address({ address: '::1' }) },
  { label: 'documentation', address: address({ address: '2001:db8::1' }) },
  { label: 'multicast', address: address({ address: 'ff02::1' }) },
  { label: 'unspecified', address: address({ address: '::' }) },
  { label: 'IPv4-mapped', address: address({ address: '::ffff:192.0.2.1' }) },
  { label: 'IPv4', address: address({ address: '203.0.113.5', family: 'IPv4' }) },
]

describe('isStableGlobalIPv6', () => {
  it('accepts a plain global unicast IPv6 address', () => {
    expect(isStableGlobalIPv6(GLOBAL)).toBe(true)
  })

  it.each(EXCLUDED)('rejects $label', ({ address: candidate }) => {
    expect(isStableGlobalIPv6(candidate)).toBe(false)
  })
})

describe('selectStableAddress', () => {
  it('returns null when there is no usable address', () => {
    expect(selectStableAddress([])).toBeNull()
    expect(selectStableAddress(EXCLUDED.map((entry) => entry.address))).toBeNull()
  })

  it('selects the only global unicast address among noise', () => {
    const all = [...EXCLUDED.map((entry) => entry.address), GLOBAL]
    expect(selectStableAddress(all)).toEqual(GLOBAL)
  })

  it('prefers the lowest numeric address among multiple candidates', () => {
    expect(selectStableAddress([GLOBAL_OTHER_IFACE, GLOBAL, GLOBAL_LOWER])).toEqual(GLOBAL_LOWER)
  })

  it('is stable when the OS enumeration order changes', () => {
    const all = [GLOBAL, GLOBAL_OTHER_IFACE, GLOBAL_LOWER]
    const forward = selectStableAddress(all)
    const backward = selectStableAddress([...all].reverse())
    expect(forward).toEqual(backward)
  })

  it('restricts selection to the configured interface', () => {
    const all = [GLOBAL, GLOBAL_OTHER_IFACE]
    expect(selectStableAddress(all, { interface: 'en1' })).toEqual(GLOBAL_OTHER_IFACE)
    expect(selectStableAddress(all, { interface: 'en0' })).toEqual(GLOBAL)
    expect(selectStableAddress(all, { interface: 'auto' })).toEqual(GLOBAL)
  })

  it('returns null when the requested interface has no usable address', () => {
    expect(selectStableAddress([GLOBAL], { interface: 'wlan9' })).toBeNull()
    expect(
      selectStableAddress([address({ address: '2001:4860:4860::1234', interface: 'wlan9', temporary: true })]),
    ).toBeNull()
  })

  it('breaks exact address ties by interface name', () => {
    const onB = address({ address: '2001:4860:4860::8888', interface: 'enb' })
    const onA = address({ address: '2001:4860:4860::8888', interface: 'ena' })
    expect(selectStableAddress([onB, onA])?.interface).toBe('ena')
  })
})

describe('rankStableAddresses', () => {
  it('returns every eligible candidate in deterministic order', () => {
    const ranked = rankStableAddresses([GLOBAL_OTHER_IFACE, GLOBAL, GLOBAL_LOWER])
    expect(ranked.map((entry) => entry.address)).toEqual([
      '2001:4860:0000::1',
      '2001:4860:4860::8888',
      '2606:4700:4700::1111',
    ])
  })

  it('does not mutate the input array', () => {
    const input = [GLOBAL_OTHER_IFACE, GLOBAL]
    const snapshot = [...input]
    rankStableAddresses(input)
    expect(input).toEqual(snapshot)
  })
})

describe('compareAddresses', () => {
  it('orders by numeric address bytes, not by text', () => {
    expect(compareAddresses(GLOBAL_LOWER, GLOBAL)).toBeLessThan(0)
    expect(compareAddresses(GLOBAL, GLOBAL_LOWER)).toBeGreaterThan(0)
    expect(compareAddresses(GLOBAL, GLOBAL)).toBe(0)
  })

  it('falls back to interface name, then text', () => {
    const left = address({ address: '2001:4860:4860::8888', interface: 'ena' })
    const right = address({ address: '2001:4860:4860::8888', interface: 'enb' })
    expect(compareAddresses(left, right)).toBeLessThan(0)
  })
})
