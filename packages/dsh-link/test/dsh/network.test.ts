import { describe, expect, it } from 'vitest'
import type { NetworkInterfaceInfo } from 'node:os'
import {
  OsNetworkSource,
  colonizeHexAddress,
  normalizeAddressKey,
  parseIfconfig,
  parseProcNetIfInet6,
} from '../../src/dsh/network.js'

/** Kernel-flag parsers and the `NetworkSource` over injected interface/command data. */

// Columns: address ifindex prefixlen scope flags devname; 0x01 = temporary, 0x20 = deprecated.
const IF_INET6 = [
  '00000000000000000000000000000001 01 80 10 80       lo0',
  '2a010000000000000000000000000001 05 40 00 00       en0',
  '2a010000000000000000000000000002 05 40 00 01       en0',
  'fe800000000000000000000000000001 05 40 00 20       en0',
].join('\n')

const IFCONFIG = [
  'lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384',
  '\tinet6 ::1 prefixlen 128',
  '\tinet 127.0.0.1 netmask 0xff000000',
  'en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500',
  '\tinet6 2a01:0:0:0:0:0:0:1 prefixlen 64 secured scopeid 0x5',
  '\tinet6 2a01:0:0:0:0:0:0:2 prefixlen 64 autoconf temporary',
  '\tinet6 2a01:0:0:0:0:0:0:3 prefixlen 64 autoconf deprecated',
  '\tinet 192.168.1.2 netmask 0xffffff00 broadcast 192.168.1.255',
].join('\n')

describe('colonizeHexAddress', () => {
  it('expands 32 hex digits into eight groups', () => {
    expect(colonizeHexAddress('2a010000000000000000000000000001')).toBe('2a01:0000:0000:0000:0000:0000:0000:0001')
  })
})

describe('parseProcNetIfInet6', () => {
  it('reads prefix length and the temporary/deprecated flags', () => {
    const flags = parseProcNetIfInet6(IF_INET6)
    expect(flags.get('2a01::1')).toEqual({ prefixLength: 64, temporary: false, deprecated: false })
    expect(flags.get('2a01::2')).toEqual({ prefixLength: 64, temporary: true, deprecated: false })
    expect(flags.get('fe80::1')).toEqual({ prefixLength: 64, temporary: false, deprecated: true })
  })

  it('ignores malformed lines', () => {
    expect(parseProcNetIfInet6('nonsense\n\n')).toEqual(new Map())
  })
})

describe('parseIfconfig', () => {
  it('maps macOS inet6 lines, including temporary and deprecated', () => {
    const flags = parseIfconfig(IFCONFIG)
    expect(flags.get('2a01::1')?.temporary).toBe(false)
    expect(flags.get('2a01::2')?.temporary).toBe(true)
    expect(flags.get('2a01::3')?.deprecated).toBe(true)
    expect(flags.get('2a01::1')?.prefixLength).toBe(64)
  })

  it('strips the scope id so the address keys match os.networkInterfaces()', () => {
    const flags = parseIfconfig('\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x5')
    expect(flags.has('fe80::1')).toBe(true)
    expect(flags.has('fe80::1%en0')).toBe(false)
  })
})

describe('normalizeAddressKey', () => {
  it('folds equivalent spellings and unparseable values', () => {
    expect(normalizeAddressKey('2A01:0:0:0:0:0:0:1')).toBe('2a01::1')
    expect(normalizeAddressKey('not-an-address')).toBe('not-an-address')
  })
})

describe('OsNetworkSource', () => {
  const interfaces = {
    lo0: [{ address: '::1', family: 'IPv6', cidr: '::1/128', internal: true } as NetworkInterfaceInfo],
    en0: [
      { address: '2a01:0:0:0:0:0:0:2', family: 'IPv6', cidr: '2a01::2/64', internal: false } as NetworkInterfaceInfo,
      { address: '192.168.1.2', family: 'IPv4', cidr: '192.168.1.2/24', internal: false } as NetworkInterfaceInfo,
    ],
  }

  it('joins os addresses with the kernel flags', async () => {
    const source = new OsNetworkSource({
      platform: 'darwin',
      listInterfaces: () => interfaces,
      runIfconfig: async () => IFCONFIG,
    })
    const addresses = await source.listAddresses()
    const temporary = addresses.find((entry) => entry.address === '2a01:0:0:0:0:0:0:2')
    expect(temporary).toMatchObject({ interface: 'en0', family: 'IPv6', temporary: true, deprecated: false, prefixLength: 64 })
    expect(addresses.find((entry) => entry.address === '192.168.1.2')?.family).toBe('IPv4')
  })

  it('falls back to the CIDR prefix and stable flags when the command fails', async () => {
    const source = new OsNetworkSource({
      platform: 'darwin',
      listInterfaces: () => interfaces,
      runIfconfig: async () => {
        throw new Error('ifconfig missing')
      },
    })
    const addresses = await source.listAddresses()
    expect(addresses.find((entry) => entry.address === '::1')).toMatchObject({ prefixLength: 128, temporary: false })
  })

  it('reads /proc/net/if_inet6 on linux', async () => {
    const source = new OsNetworkSource({
      platform: 'linux',
      listInterfaces: () => ({
        en0: [{ address: 'fe80::1', family: 'IPv6', cidr: 'fe80::1/64', internal: false } as NetworkInterfaceInfo],
      }),
      readProcFile: async () => IF_INET6,
      runIfconfig: async () => {
        throw new Error('unused')
      },
    })
    const addresses = await source.listAddresses()
    expect(addresses.some((entry) => entry.deprecated)).toBe(true)
  })
})
