import { classifyIPv6, normalizeIPv6, parseIPv6 } from './ipv6.js'

/**
 * A network address as reported by the host's `os.networkInterfaces()` (or any
 * equivalent `NetworkSource` implementation). `temporary` / `deprecated` flag the
 * IPv6 privacy-extension and preferred-lifetime states.
 */
export interface NetAddress {
  readonly interface: string
  readonly address: string
  readonly family: 'IPv4' | 'IPv6'
  readonly temporary: boolean
  readonly deprecated: boolean
  readonly prefixLength: number
}

export type InterfaceSelection = string | 'auto'

export interface SelectStableAddressOptions {
  /**
   * `auto` (default) considers every interface, any other value restricts selection
   * to the interface with that exact name.
   */
  readonly interface?: InterfaceSelection
}

/**
 * True when the address is an IPv6 global unicast address that is safe to publish:
 * not temporary (privacy extension), not deprecated (preferred lifetime expired) and
 * not loopback / link-local / ULA / multicast / documentation / unspecified.
 */
export function isStableGlobalIPv6(address: NetAddress): boolean {
  if (address.family !== 'IPv6') return false
  if (address.temporary || address.deprecated) return false
  return classifyIPv6(address.address) === 'global-unicast'
}

/** Stable candidates only, in deterministic order (see `compareAddresses`). */
export function rankStableAddresses(
  addresses: readonly NetAddress[],
  options: SelectStableAddressOptions = {},
): NetAddress[] {
  const targetInterface = options.interface ?? 'auto'
  return addresses
    .filter((address) => isStableGlobalIPv6(address))
    .filter((address) => targetInterface === 'auto' || address.interface === targetInterface)
    .slice()
    .sort(compareAddresses)
}

/**
 * Deterministic ordering: numeric address bytes ascending, then interface name,
 * then the original (normalized) address string. Two runs over the same set always
 * pick the same address, regardless of OS enumeration order.
 */
export function compareAddresses(left: NetAddress, right: NetAddress): number {
  const leftBytes = parseIPv6(left.address)
  const rightBytes = parseIPv6(right.address)
  if (leftBytes && rightBytes) {
    for (let i = 0; i < 16; i += 1) {
      const delta = leftBytes[i]! - rightBytes[i]!
      if (delta !== 0) return delta
    }
  }
  if (left.interface !== right.interface) return left.interface < right.interface ? -1 : 1
  const leftText = normalizeIPv6(left.address) ?? left.address
  const rightText = normalizeIPv6(right.address) ?? right.address
  if (leftText === rightText) return 0
  return leftText < rightText ? -1 : 1
}

/**
 * Pick the stable public IPv6 address to publish, or `null` when there is none.
 *
 * Candidates must be global unicast and neither temporary nor deprecated. When
 * `options.interface` names an interface, only that interface is considered.
 * Among multiple candidates the lowest numeric address wins, so the choice is
 * stable across polls.
 */
export function selectStableAddress(
  addresses: readonly NetAddress[],
  options: SelectStableAddressOptions = {},
): NetAddress | null {
  return rankStableAddresses(addresses, options)[0] ?? null
}
