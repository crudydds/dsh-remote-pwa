import { describe, expect, it } from 'vitest'
import {
  classifyIPv6,
  isGlobalUnicastIPv6,
  isValidIPv6,
  normalizeGlobalUnicastIPv6,
  normalizeIPv6,
  parseIPv6,
} from '../src/index.ts'

describe('parseIPv6', () => {
  it('parses full, compressed and dotted-quad forms', () => {
    expect(parseIPv6('2001:0db8:0000:0000:0000:0000:0000:0001')).toHaveLength(16)
    expect(parseIPv6('::1')).toHaveLength(16)
    expect(parseIPv6('::ffff:192.0.2.1')).toHaveLength(16)
    expect(parseIPv6('::')).toHaveLength(16)
  })

  it.each([
    '',
    'hello',
    '2001:db8',
    '1:2:3:4:5:6:7:8:9',
    '1::2::3',
    ':::',
    '12345::1',
    'fe80::1%en0',
    '::ffff:300.1.1.1',
    '2001:db8::g',
  ])('rejects %j', (input) => {
    expect(parseIPv6(input)).toBeNull()
    expect(isValidIPv6(input)).toBe(false)
  })

  it('accepts surrounding whitespace only after trimming', () => {
    expect(normalizeIPv6('  2001:db8::1  ')).toBe('2001:db8::1')
  })
})

describe('normalizeIPv6 (RFC 5952)', () => {
  it.each([
    ['2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
    ['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
    ['0:0:0:0:0:0:0:0', '::'],
    ['0:0:0:0:0:0:0:1', '::1'],
    ['1:0:0:0:0:0:0:0', '1::'],
    ['1:0:0:2:0:0:3:4', '1::2:0:0:3:4'],
    ['fe80:0000:0000:0000:0204:61ff:fe9d:f156', 'fe80::204:61ff:fe9d:f156'],
    ['2001:0DB8:0000:0000:0000:ff00:0042:8329', '2001:db8::ff00:42:8329'],
    ['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'],
    ['::ffff:192.168.0.1', '::ffff:192.168.0.1'],
    ['::ffff:c000:0201', '::ffff:192.0.2.1'],
    ['2001:db8::1', '2001:db8::1'],
  ])('normalizes %j to %j', (input, expected) => {
    expect(normalizeIPv6(input)).toBe(expected)
  })

  it('compresses the leftmost run on ties', () => {
    expect(normalizeIPv6('2001:0:0:1:0:0:1:1')).toBe('2001::1:0:0:1:1')
    expect(normalizeIPv6('2001:0:0:1:0:0:0:1')).toBe('2001:0:0:1::1')
  })

  it('returns null for invalid input', () => {
    expect(normalizeIPv6('not-an-address')).toBeNull()
  })

  it('is idempotent', () => {
    for (const input of ['2001:0db8::1', '::ffff:192.0.2.1', 'fd00::1', '::1', '::']) {
      const once = normalizeIPv6(input)
      expect(once).not.toBeNull()
      expect(normalizeIPv6(once!)).toBe(once)
    }
  })
})

describe('classifyIPv6', () => {
  it.each([
    ['::', 'unspecified'],
    ['0:0:0:0:0:0:0:0', 'unspecified'],
    ['::1', 'loopback'],
    ['0:0:0:0:0:0:0:1', 'loopback'],
    ['::ffff:192.0.2.1', 'ipv4-mapped'],
    ['::ffff:0:0', 'ipv4-mapped'],
    ['fe80::1', 'link-local'],
    ['febf::1', 'link-local'],
    ['fd00::1', 'unique-local'],
    ['fc00::1', 'unique-local'],
    ['ff02::1', 'multicast'],
    ['2001:db8::1', 'documentation'],
    ['2001:db8:ffff:ffff::1', 'documentation'],
    ['2001:4860:4860::8888', 'global-unicast'],
    ['2606:4700:4700::1111', 'global-unicast'],
    ['2a00:1450:4001:81b::200e', 'global-unicast'],
    ['3fff::1', 'global-unicast'],
    ['fec0::1', 'reserved'],
    ['64:ff9b::1', 'reserved'],
    ['192.168.0.1', 'invalid'],
    ['not-an-address', 'invalid'],
  ])('classifies %j as %s', (input, expected) => {
    expect(classifyIPv6(input)).toBe(expected)
  })

  it('treats documentation prefixes as non-publishable', () => {
    expect(isGlobalUnicastIPv6('2001:db8::1')).toBe(false)
    expect(isGlobalUnicastIPv6('2001:4860:4860::8888')).toBe(true)
    expect(isGlobalUnicastIPv6('fd00::1')).toBe(false)
    expect(isGlobalUnicastIPv6('fe80::1')).toBe(false)
    expect(isGlobalUnicastIPv6('::1')).toBe(false)
    expect(isGlobalUnicastIPv6('ff02::1')).toBe(false)
    expect(isGlobalUnicastIPv6('::ffff:192.0.2.1')).toBe(false)
    expect(isGlobalUnicastIPv6('::')).toBe(false)
  })

  it('normalizes only global unicast addresses', () => {
    expect(normalizeGlobalUnicastIPv6('2001:4860:0:0:0:0:0:1')).toBe('2001:4860::1')
    expect(normalizeGlobalUnicastIPv6('fd00::1')).toBeNull()
  })
})
