import { z } from 'zod'

/**
 * IPv6 parsing, RFC 5952 normalization and address classification.
 *
 * Pure functions only: no I/O, no Node built-ins, usable from the browser bundle.
 */

/**
 * Address classes used by the server's validation and by the plugin's address
 * selection. `invalid` makes the classifier total: malformed input never throws.
 */
export const IPV6_ADDRESS_CLASSES = [
  'global-unicast',
  'loopback',
  'link-local',
  'unique-local',
  'multicast',
  'documentation',
  'unspecified',
  'ipv4-mapped',
  'reserved',
  'invalid',
] as const

export type IPv6AddressClass = (typeof IPV6_ADDRESS_CLASSES)[number]

export const IPv6AddressClassSchema = z.enum(IPV6_ADDRESS_CLASSES)

const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const HEXTET_PATTERN = /^[0-9A-Fa-f]{1,4}$/

function parseIPv4(address: string): readonly number[] | null {
  const match = IPV4_PATTERN.exec(address)
  if (!match) return null
  const octets: number[] = []
  for (let i = 1; i <= 4; i += 1) {
    const octet = Number(match[i])
    if (!Number.isInteger(octet) || octet > 255) return null
    octets.push(octet)
  }
  return octets
}

/** Parse colon-separated hextets; the final part may be dotted-quad. */
function parseHextets(part: string): number[] | null {
  if (part === '') return []
  const pieces = part.split(':')
  const hextets: number[] = []
  for (let i = 0; i < pieces.length; i += 1) {
    const piece = pieces[i]!
    if (piece === '') return null
    const isLast = i === pieces.length - 1
    if (isLast && piece.includes('.')) {
      const octets = parseIPv4(piece)
      if (!octets) return null
      hextets.push((octets[0]! << 8) | octets[1]!, (octets[2]! << 8) | octets[3]!)
      continue
    }
    if (!HEXTET_PATTERN.test(piece)) return null
    hextets.push(Number.parseInt(piece, 16))
  }
  return hextets
}

/**
 * Parse an IPv6 address (optionally ending in a dotted-quad) into 16 bytes.
 * Returns `null` for anything malformed. Zone identifiers (`%eth0`) are rejected.
 */
export function parseIPv6(address: string): Uint8Array | null {
  if (typeof address !== 'string') return null
  const input = address.trim()
  if (input.length === 0 || input.length > 45) return null
  if (!/^[0-9A-Fa-f:.]+$/.test(input)) return null

  const compressionIndex = input.indexOf('::')
  if (compressionIndex !== -1 && input.indexOf('::', compressionIndex + 2) !== -1) return null

  let hextets: number[]
  if (compressionIndex === -1) {
    const parsed = parseHextets(input)
    if (!parsed || parsed.length !== 8) return null
    hextets = parsed
  } else {
    const left = parseHextets(input.slice(0, compressionIndex))
    const right = parseHextets(input.slice(compressionIndex + 2))
    if (!left || !right) return null
    const missing = 8 - left.length - right.length
    if (missing < 1) return null
    hextets = [...left, ...new Array<number>(missing).fill(0), ...right]
  }

  const bytes = new Uint8Array(16)
  for (let i = 0; i < 8; i += 1) {
    const hextet = hextets[i]!
    bytes[i * 2] = (hextet >> 8) & 0xff
    bytes[i * 2 + 1] = hextet & 0xff
  }
  return bytes
}

export function isValidIPv6(address: string): boolean {
  return parseIPv6(address) !== null
}

function toHextets(bytes: Uint8Array): number[] {
  const hextets: number[] = []
  for (let i = 0; i < 8; i += 1) {
    hextets.push((bytes[i * 2]! << 8) | bytes[i * 2 + 1]!)
  }
  return hextets
}

function formatIPv4Mapped(bytes: Uint8Array): string {
  return `::ffff:${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`
}

/**
 * RFC 5952 canonical text form: lowercase, no leading zeros, longest run of two or
 * more zero hextets compressed to `::` (leftmost run wins on ties), IPv4-mapped
 * addresses rendered as `::ffff:a.b.c.d`.
 *
 * Returns `null` when the input is not a valid IPv6 address.
 */
export function normalizeIPv6(address: string): string | null {
  const bytes = parseIPv6(address)
  if (!bytes) return null

  const hextets = toHextets(bytes)

  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    return formatIPv4Mapped(bytes)
  }

  let bestStart = -1
  let bestLength = 0
  let runStart = -1
  for (let i = 0; i <= 8; i += 1) {
    const isZero = i < 8 && hextets[i] === 0
    if (isZero && runStart === -1) {
      runStart = i
    } else if (!isZero && runStart !== -1) {
      const runLength = i - runStart
      // Strictly greater keeps the leftmost run on ties (RFC 5952 §4.2.2).
      if (runLength > bestLength) {
        bestStart = runStart
        bestLength = runLength
      }
      runStart = -1
    }
  }

  const hex = hextets.map((hextet) => hextet.toString(16))

  if (bestLength < 2) return hex.join(':')

  const left = hex.slice(0, bestStart).join(':')
  const right = hex.slice(bestStart + bestLength).join(':')
  if (left !== '' && right !== '') return `${left}::${right}`
  if (left !== '') return `${left}::`
  if (right !== '') return `::${right}`
  return '::'
}

/**
 * Classify an IPv6 address. Order matters:
 * unspecified / loopback / IPv4-mapped are all inside the `::/8` range, and the
 * documentation prefix `2001:db8::/32` is inside the global unicast `2000::/3`.
 */
export function classifyIPv6(address: string): IPv6AddressClass {
  const bytes = parseIPv6(address)
  if (!bytes) return 'invalid'

  if (bytes.every((byte) => byte === 0)) return 'unspecified'

  const hextets = toHextets(bytes)

  if (hextets.slice(0, 7).every((hextet) => hextet === 0) && hextets[7] === 1) return 'loopback'

  const isIPv4Mapped =
    hextets.slice(0, 5).every((hextet) => hextet === 0) && hextets[5] === 0xffff
  if (isIPv4Mapped) return 'ipv4-mapped'

  // fe80::/10
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) return 'link-local'
  // fc00::/7
  if ((bytes[0]! & 0xfe) === 0xfc) return 'unique-local'
  // ff00::/8
  if (bytes[0] === 0xff) return 'multicast'
  // 2001:db8::/32
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) {
    return 'documentation'
  }
  // 2000::/3
  if ((bytes[0]! & 0xe0) === 0x20) return 'global-unicast'

  return 'reserved'
}

/** Global unicast per RFC 4291 (`2000::/3`), excluding documentation addresses. */
export function isGlobalUnicastIPv6(address: string): boolean {
  return classifyIPv6(address) === 'global-unicast'
}

/** Canonical (RFC 5952) text for a global unicast IPv6 address, else `null`. */
export function normalizeGlobalUnicastIPv6(address: string): string | null {
  return isGlobalUnicastIPv6(address) ? normalizeIPv6(address) : null
}
