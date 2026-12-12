import { execFile } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'
import { promisify } from 'node:util'
import { normalizeIPv6, type NetAddress, type NetworkSource } from '@dsh-link/shared'

/**
 * `NetworkSource` over `node:os` plus the platform's own IPv6 address flags.
 *
 * `os.networkInterfaces()` reports family, address and CIDR but never the
 * `temporary` / `deprecated` flags RFC 8981 privacy addresses need, so the flags
 * come from the kernel: `/proc/net/if_inet6` on Linux and `ifconfig` on macOS.
 * Both spell the two flags `temporary` and `deprecated`, so this adapter accepts
 * recorded command output and is unit-tested without a live network.
 */

const runFile = promisify(execFile)

/** `IFA_F_TEMPORARY` (identical to `IFA_F_SECONDARY`) and `IFA_F_DEPRECATED`, linux/if_addr.h. */
const IFA_F_TEMPORARY = 0x01
const IFA_F_DEPRECATED = 0x20

/** Address facts the kernel knows but Node's `os` module does not expose. */
export interface AddressFlags {
  readonly prefixLength: number
  readonly temporary: boolean
  readonly deprecated: boolean
}

/** Normalize an address for map keys, keeping the original when it is unparseable. */
export function normalizeAddressKey(address: string): string {
  try {
    const normalized = normalizeIPv6(address)
    return typeof normalized === 'string' && normalized !== '' ? normalized : address.toLowerCase()
  } catch {
    return address.toLowerCase()
  }
}

/** Expand the 32 hex digits of `if_inet6` into a full eight-group address. */
export function colonizeHexAddress(hex: string): string {
  const groups: string[] = []
  for (let index = 0; index < 32; index += 4) groups.push(hex.slice(index, index + 4))
  return groups.join(':')
}

/**
 * Parse `/proc/net/if_inet6`.
 *
 * Columns: `address ifindex prefixlen scope flags devname`, where the address is
 * 32 hex digits and `prefixlen`/`flags` are hexadecimal.
 */
export function parseProcNetIfInet6(text: string): Map<string, AddressFlags> {
  const flags = new Map<string, AddressFlags>()
  for (const line of text.split('\n')) {
    const fields = line.trim().split(/\s+/u)
    if (fields.length < 5) continue
    const [hex, , prefixHex, , flagsHex] = fields
    if (hex === undefined || !/^[0-9a-fA-F]{32}$/u.test(hex)) continue
    const bits = Number.parseInt(flagsHex ?? '0', 16)
    flags.set(normalizeAddressKey(colonizeHexAddress(hex)), {
      prefixLength: Number.parseInt(prefixHex ?? '0', 16),
      temporary: (bits & IFA_F_TEMPORARY) !== 0,
      deprecated: (bits & IFA_F_DEPRECATED) !== 0,
    })
  }
  return flags
}

/**
 * Parse the `inet` / `inet6` lines of macOS `ifconfig -a`.
 *
 * `inet6 2a01:... prefixlen 64 autoconf temporary` is the shape that matters; the
 * absence of the words means neither flag is set.
 */
export function parseIfconfig(text: string): Map<string, AddressFlags> {
  const flags = new Map<string, AddressFlags>()
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    const match = /^(inet6?)\s+(\S+)(.*)$/u.exec(line)
    if (match === null) continue
    const [, kind, rawAddress, rest] = match
    if (rawAddress === undefined || rest === undefined) continue
    if (kind === 'inet' && rawAddress.includes(':')) continue
    const address = rawAddress.split('%', 1)[0] ?? rawAddress
    if (address === '') continue
    const prefix = /prefixlen\s+(\d+)/u.exec(rest)
    const words = new Set(rest.split(/\s+/u))
    flags.set(normalizeAddressKey(address), {
      prefixLength: prefix === null ? 0 : Number.parseInt(prefix[1] as string, 10),
      temporary: words.has('temporary'),
      deprecated: words.has('deprecated'),
    })
  }
  return flags
}

function prefixLengthOf(info: NetworkInterfaceInfo): number {
  const cidr = typeof info.cidr === 'string' ? info.cidr : null
  if (cidr === null) return 0
  const slash = cidr.lastIndexOf('/')
  if (slash === -1) return 0
  const parsed = Number.parseInt(cidr.slice(slash + 1), 10)
  return Number.isFinite(parsed) ? parsed : 0
}

function familyOf(info: NetworkInterfaceInfo): 'IPv4' | 'IPv6' | null {
  const family = String(info.family)
  if (family.endsWith('4')) return 'IPv4'
  if (family.endsWith('6')) return 'IPv6'
  return null
}

/** Injection seams so tests never read the real host network. */
export interface NetworkSourceOptions {
  readonly platform?: NodeJS.Platform
  readonly listInterfaces?: () => NodeJS.Dict<NetworkInterfaceInfo[]>
  readonly readProcFile?: (path: string) => Promise<string>
  readonly runIfconfig?: () => Promise<string>
}

async function defaultIfconfig(): Promise<string> {
  const { stdout } = await runFile('ifconfig', ['-a'], { maxBuffer: 4 * 1024 * 1024 })
  return String(stdout)
}

async function defaultReadProcFile(path: string): Promise<string> {
  return readFile(path, 'utf8')
}

/** Enumerate every IPv4/IPv6 address with the platform's temporary/deprecated flags. */
export class OsNetworkSource implements NetworkSource {
  readonly #platform: NodeJS.Platform
  readonly #listInterfaces: () => NodeJS.Dict<NetworkInterfaceInfo[]>
  readonly #readProcFile: (path: string) => Promise<string>
  readonly #runIfconfig: () => Promise<string>

  constructor(options: NetworkSourceOptions = {}) {
    this.#platform = options.platform ?? process.platform
    this.#listInterfaces = options.listInterfaces ?? networkInterfaces
    this.#readProcFile = options.readProcFile ?? defaultReadProcFile
    this.#runIfconfig = options.runIfconfig ?? defaultIfconfig
  }

  async listAddresses(): Promise<NetAddress[]> {
    const flags = await this.#readFlags()
    const result: NetAddress[] = []
    for (const [name, infos] of Object.entries(this.#listInterfaces())) {
      for (const info of infos ?? []) {
        const family = familyOf(info)
        if (family === null) continue
        const known = flags.get(normalizeAddressKey(info.address))
        result.push({
          interface: name,
          address: info.address,
          family,
          temporary: known?.temporary ?? false,
          deprecated: known?.deprecated ?? false,
          prefixLength: known?.prefixLength ?? prefixLengthOf(info),
        })
      }
    }
    return result
  }

  async #readFlags(): Promise<Map<string, AddressFlags>> {
    try {
      if (this.#platform === 'linux') {
        return parseProcNetIfInet6(await this.#readProcFile('/proc/net/if_inet6'))
      }
      if (this.#platform === 'darwin') return parseIfconfig(await this.#runIfconfig())
    } catch {
      // Flags are an optimization: without them every address is simply stable.
    }
    return new Map()
  }
}
