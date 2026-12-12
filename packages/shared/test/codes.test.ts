import { describe, expect, it } from 'vitest'
import {
  BASE32_ALPHABET,
  HOST_CODE_ENTROPY_BYTES,
  HOST_CODE_LENGTH,
  INVITE_CODE_ENTROPY_BYTES,
  INVITE_CODE_LENGTH,
  SUBDOMAIN_ENTROPY_BYTES,
  SUBDOMAIN_LENGTH,
  buildFqdn,
  formatInviteCode,
  generateHostCode,
  generateInviteCode,
  generateSubdomain,
  isValidHostCode,
  isValidInviteCode,
  isValidSubdomain,
  normalizeHostCode,
  normalizeInviteCode,
  normalizeSubdomain,
} from '../src/index.ts'

/** Deterministic random source that records the requested length. */
function fixedRandom(byte: number, calls: number[] = []): (length: number) => Uint8Array {
  return (length: number) => {
    calls.push(length)
    return new Uint8Array(length).fill(byte)
  }
}

const CODE_ALPHABET_PATTERN = /^[23456789ABCDEFGHJKLMNOPQRSTVWXYZ]+$/
const SUBDOMAIN_ALPHABET_PATTERN = /^[23456789abcdefghjklmnopqrstvwxyz]+$/

describe('base32 alphabet', () => {
  it('has exactly 32 unambiguous symbols and no 0, 1, I or U', () => {
    expect(BASE32_ALPHABET).toHaveLength(32)
    expect(new Set(BASE32_ALPHABET).size).toBe(32)
    expect(BASE32_ALPHABET).not.toMatch(/[01IU]/)
    expect(BASE32_ALPHABET).toMatch(CODE_ALPHABET_PATTERN)
  })
})

describe('invite codes', () => {
  it('generates 128 bits from 16 random bytes and displays 5-5-5-5-6', () => {
    const calls: number[] = []
    const code = generateInviteCode(fixedRandom(0, calls))
    expect(calls).toEqual([INVITE_CODE_ENTROPY_BYTES])
    expect(code).toBe('22222-22222-22222-22222-222222')
    expect(normalizeInviteCode(code)).toHaveLength(INVITE_CODE_LENGTH)
    expect(CODE_ALPHABET_PATTERN.test(normalizeInviteCode(code)!)).toBe(true)
  })

  it('maps a fully set random source to the last alphabet symbol', () => {
    expect(generateInviteCode(fixedRandom(0xff))).toBe('ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZW')
  })

  it('is deterministic for a given random source', () => {
    const bytes = Uint8Array.from({ length: 16 }, (_, index) => (index * 17) % 256)
    const random = () => bytes
    expect(generateInviteCode(random)).toBe(generateInviteCode(random))
  })

  it.each([
    ['ab3k7mnpab3k7mnpab3k7mnpab', 'AB3K7MNPAB3K7MNPAB3K7MNPAB'],
    ['AB3K7MNP-AB3K7MNP-AB3K7MNP-AB', 'AB3K7MNPAB3K7MNPAB3K7MNPAB'],
    ['  AB3K 7MNP_AB3K.7MNP AB3K 7MNP-AB  ', 'AB3K7MNPAB3K7MNPAB3K7MNPAB'],
    ['AB3K7MNPAB3K7MNPAB3K7MNP0B', 'AB3K7MNPAB3K7MNPAB3K7MNPOB'],
    ['AB3K7MNPAB3K7MNPAB3K7MNP1B', 'AB3K7MNPAB3K7MNPAB3K7MNPLB'],
    ['AB3K7MNPAB3K7MNPAB3K7MNPIB', 'AB3K7MNPAB3K7MNPAB3K7MNPLB'],
  ])('normalizes %j to %j', (input, expected) => {
    expect(normalizeInviteCode(input)).toBe(expected)
  })

  it.each(['', 'too-short', 'AB3K7MNPAB3K7MNPAB3K7MNPAB3K', 'AB3K7MNPAB3K7MNPAB3K7MNPU!'])(
    'rejects %j',
    (input) => {
      expect(normalizeInviteCode(input)).toBeNull()
      expect(isValidInviteCode(input)).toBe(false)
    },
  )

  it('formats a canonical code and rejects invalid ones', () => {
    const canonical = 'AB3K7MNPAB3K7MNPAB3K7MNPAB'
    expect(formatInviteCode(canonical)).toBe('AB3K7-MNPAB-3K7MN-PAB3K-7MNPAB')
    expect(() => formatInviteCode('nope')).toThrow(TypeError)
  })
})

describe('host codes', () => {
  it('generates 8 uppercase symbols from 5 random bytes', () => {
    const calls: number[] = []
    const code = generateHostCode(fixedRandom(0, calls))
    expect(calls).toEqual([HOST_CODE_ENTROPY_BYTES])
    expect(code).toBe('22222222')
    expect(code).toHaveLength(HOST_CODE_LENGTH)
  })

  it('never emits ambiguous characters', () => {
    for (let byte = 0; byte < 256; byte += 1) {
      const code = generateHostCode(fixedRandom(byte))
      expect(code).toMatch(CODE_ALPHABET_PATTERN)
      expect(code).not.toMatch(/[01IU]/)
    }
  })

  it.each([
    ['ab3k7mnp', 'AB3K7MNP'],
    ['AB-3K-7M-NP', 'AB3K7MNP'],
    ['ab3k 7mnp', 'AB3K7MNP'],
    ['01234567', 'OL234567'],
    ['AB3K7MN0', 'AB3K7MNO'],
    ['AB3K7MN1', 'AB3K7MNL'],
    ['AB3K7MNi', 'AB3K7MNL'],
  ])('normalizes %j to %j', (input, expected) => {
    expect(normalizeHostCode(input)).toBe(expected)
    expect(isValidHostCode(expected)).toBe(true)
  })

  it.each(['', 'ABCDEFG', 'ABCDEFGHJ', 'ABCDEFGU', 'ABCD!FGH', 'ABCDEFG$'])(
    'rejects %j',
    (input) => {
      expect(normalizeHostCode(input)).toBeNull()
      expect(isValidHostCode(input)).toBe(false)
    },
  )
})

describe('subdomains', () => {
  it('generates 6 lowercase symbols from 4 random bytes', () => {
    const calls: number[] = []
    const label = generateSubdomain(fixedRandom(0, calls))
    expect(calls).toEqual([SUBDOMAIN_ENTROPY_BYTES])
    expect(label).toHaveLength(SUBDOMAIN_LENGTH)
    expect(label).toBe('222222')
  })

  it('never emits ambiguous characters', () => {
    for (let byte = 0; byte < 256; byte += 1) {
      const label = generateSubdomain(fixedRandom(byte))
      expect(label).toMatch(SUBDOMAIN_ALPHABET_PATTERN)
      expect(label).not.toMatch(/[01iu]/)
    }
  })

  it.each([
    ['AB3K7M', 'ab3k7m'],
    ['ab-3k-7m', 'ab3k7m'],
    ['AB3K70', 'ab3k7o'],
    ['AB3K71', 'ab3k7l'],
    ['AB3K7I', 'ab3k7l'],
  ])('normalizes %j to %j', (input, expected) => {
    expect(normalizeSubdomain(input)).toBe(expected)
    expect(isValidSubdomain(expected)).toBe(true)
  })

  it.each(['', 'ab3k7', 'ab3k7mn', 'ab3k7mu', 'ab3k7m!'])('rejects %j', (input) => {
    expect(normalizeSubdomain(input)).toBeNull()
  })
})

describe('buildFqdn', () => {
  it('joins a canonical subdomain and a base domain', () => {
    expect(buildFqdn('AB3K7M', 'dsh.example.com')).toBe('ab3k7m.dsh.example.com')
    expect(buildFqdn('ab3k7m', 'DSH.Example.COM.')).toBe('ab3k7m.dsh.example.com')
  })

  it.each([
    ['bad', 'dsh.example.com'],
    ['ab3k7m', 'localhost'],
    ['ab3k7m', ''],
    ['ab3k7m', 'dsh..example.com'],
  ])('returns null for %j / %j', (subdomain, baseDomain) => {
    expect(buildFqdn(subdomain, baseDomain)).toBeNull()
  })
})

describe('random source injection', () => {
  it('throws when the source returns too few bytes', () => {
    expect(() => generateHostCode(() => new Uint8Array(2))).toThrow(TypeError)
    expect(() => generateInviteCode(() => new Uint8Array(0))).toThrow(TypeError)
  })

  it('never calls crypto itself for different sources', () => {
    let calls = 0
    const random = (length: number): Uint8Array => {
      calls += 1
      return new Uint8Array(length).fill(7)
    }
    generateInviteCode(random)
    generateHostCode(random)
    generateSubdomain(random)
    expect(calls).toBe(3)
  })
})
