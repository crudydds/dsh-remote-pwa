/**
 * Human-facing code generation and normalization.
 *
 * All three codes share one 32-symbol, unambiguous alphabet: digits 2-9 plus the
 * letters A-Z minus `I` and `U` (so generated codes never contain `0`, `1`, `I` or
 * `U`). Input normalization folds case, strips separators and maps the confusable
 * characters users actually type: `0 -> O`, `1 -> L`, `i -> L`.
 *
 * The random source is injected: this module never imports `crypto`, so the same
 * code runs in the browser (WebCrypto), in Node and in tests with a fixed source.
 */

export const BASE32_ALPHABET = '23456789ABCDEFGHJKLMNOPQRSTVWXYZ'

export const INVITE_CODE_LENGTH = 26
export const HOST_CODE_LENGTH = 8
export const SUBDOMAIN_LENGTH = 6

/** Invite codes carry 128 bits of entropy (16 random bytes). */
export const INVITE_CODE_ENTROPY_BYTES = 16
/** Host codes carry 40 bits (8 symbols x 5 bits = 5 random bytes). */
export const HOST_CODE_ENTROPY_BYTES = 5
/** Subdomains carry 30 bits (6 symbols x 5 bits, from 4 random bytes). */
export const SUBDOMAIN_ENTROPY_BYTES = 4

/**
 * Random source contract. Must return at least `length` bytes; implementations
 * normally use `crypto.getRandomValues` / `crypto.randomBytes`.
 */
export type RandomBytes = (length: number) => Uint8Array

const INVITE_GROUP_SIZES = [5, 5, 5, 5, 6] as const

const HOST_CODE_PATTERN = new RegExp(`^[${BASE32_ALPHABET}]{${HOST_CODE_LENGTH}}$`)
const INVITE_CODE_PATTERN = new RegExp(`^[${BASE32_ALPHABET}]{${INVITE_CODE_LENGTH}}$`)
const SUBDOMAIN_ALPHABET = BASE32_ALPHABET.toLowerCase()
const SUBDOMAIN_PATTERN = new RegExp(`^[${SUBDOMAIN_ALPHABET}]{${SUBDOMAIN_LENGTH}}$`)

const CONFUSABLE_INPUT: Readonly<Record<string, string>> = {
  '0': 'O',
  '1': 'L',
  I: 'L',
}

function readRandom(random: RandomBytes, length: number): Uint8Array {
  const bytes = random(length)
  if (!(bytes instanceof Uint8Array) || bytes.length < length) {
    throw new TypeError('random source must return a Uint8Array of at least the requested length')
  }
  return bytes
}

/** Encode the first `symbolCount * 5` bits of `bytes` MSB-first, zero-padding the tail. */
function encodeSymbols(bytes: Uint8Array, symbolCount: number, alphabet: string): string {
  let output = ''
  let buffer = 0
  let bits = 0
  let index = 0
  for (let i = 0; i < symbolCount; i += 1) {
    while (bits < 5 && index < bytes.length) {
      buffer = (buffer << 8) | bytes[index]!
      bits += 8
      index += 1
    }
    if (bits < 5) {
      buffer <<= 5 - bits
      bits = 5
    }
    const shift = bits - 5
    const value = (buffer >> shift) & 0x1f
    buffer &= (1 << shift) - 1
    bits = shift
    output += alphabet[value]!
  }
  return output
}

/** Fold one code character into canonical uppercase form, or `null` if unusable. */
function foldCodeCharacter(character: string): string | null {
  const upper = character.toUpperCase()
  if (upper.length !== 1) return null
  const normalized = CONFUSABLE_INPUT[upper] ?? upper
  return BASE32_ALPHABET.includes(normalized) ? normalized : null
}

function canonicalizeCode(input: string): string | null {
  if (typeof input !== 'string') return null
  let canonical = ''
  for (const character of input.trim()) {
    // Separators are cosmetic: hyphens, underscores, dots and all whitespace.
    if (/[\s\-_.]/.test(character)) continue
    const folded = foldCodeCharacter(character)
    if (folded === null) return null
    canonical += folded
  }
  return canonical
}

/** Generate a 128-bit invite code, displayed as `XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`. */
export function generateInviteCode(random: RandomBytes): string {
  const bytes = readRandom(random, INVITE_CODE_ENTROPY_BYTES)
  return formatInviteCode(encodeSymbols(bytes, INVITE_CODE_LENGTH, BASE32_ALPHABET))
}

/** Group a canonical invite code for display: 5-5-5-5-6. */
export function formatInviteCode(code: string): string {
  const canonical = normalizeInviteCode(code)
  if (canonical === null) throw new TypeError('invalid invite code')
  let cursor = 0
  const groups: string[] = []
  for (const size of INVITE_GROUP_SIZES) {
    groups.push(canonical.slice(cursor, cursor + size))
    cursor += size
  }
  return groups.join('-')
}

/**
 * Normalize a user-typed invite code to its canonical ungrouped form.
 * Accepts lowercase, separators and the confusable `0`/`1`/`i` characters.
 */
export function normalizeInviteCode(input: string): string | null {
  const canonical = canonicalizeCode(input)
  if (canonical === null || !INVITE_CODE_PATTERN.test(canonical)) return null
  return canonical
}

export function isValidInviteCode(input: string): boolean {
  return normalizeInviteCode(input) !== null
}

/** Generate an 8-symbol host code (40 bits), uppercase. */
export function generateHostCode(random: RandomBytes): string {
  const bytes = readRandom(random, HOST_CODE_ENTROPY_BYTES)
  return encodeSymbols(bytes, HOST_CODE_LENGTH, BASE32_ALPHABET)
}

/** Normalize a user-typed host code (case, separators, confusables). */
export function normalizeHostCode(input: string): string | null {
  const canonical = canonicalizeCode(input)
  if (canonical === null || !HOST_CODE_PATTERN.test(canonical)) return null
  return canonical
}

export function isValidHostCode(input: string): boolean {
  return normalizeHostCode(input) !== null
}

/** Generate a 6-symbol lowercase base32 subdomain label (30 bits). */
export function generateSubdomain(random: RandomBytes): string {
  const bytes = readRandom(random, SUBDOMAIN_ENTROPY_BYTES)
  return encodeSymbols(bytes, SUBDOMAIN_LENGTH, SUBDOMAIN_ALPHABET)
}

/** Normalize a user- or storage-supplied subdomain label to lowercase canonical form. */
export function normalizeSubdomain(input: string): string | null {
  if (typeof input !== 'string') return null
  let canonical = ''
  for (const character of input.trim().toLowerCase()) {
    if (/[\s\-_.]/.test(character)) continue
    const folded = CONFUSABLE_INPUT[character.toUpperCase()]?.toLowerCase() ?? character
    if (!SUBDOMAIN_ALPHABET.includes(folded)) return null
    canonical += folded
  }
  return SUBDOMAIN_PATTERN.test(canonical) ? canonical : null
}

export function isValidSubdomain(input: string): boolean {
  return normalizeSubdomain(input) !== null
}

/** Build `<subdomain>.<baseDomain>`; `null` when either part is invalid. */
export function buildFqdn(subdomain: string, baseDomain: string): string | null {
  const label = normalizeSubdomain(subdomain)
  if (label === null) return null
  const base = baseDomain.trim().toLowerCase().replace(/\.$/, '')
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(base)) {
    return null
  }
  return `${label}.${base}`
}
