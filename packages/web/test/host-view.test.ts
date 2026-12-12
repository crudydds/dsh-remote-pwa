import { describe, expect, it } from 'vitest'

import type { DeviceHostSummary } from '@dsh-link/shared'

import type { HostSummaryView } from '../src/api.ts'
import { hostAddressView, hostCardModel, hostDetailModel } from '../src/host-view.ts'

const HOST_ID = '11111111-1111-4111-8111-111111111111'
const ISO = '2026-12-10T12:00:00.000Z'
const IPV6 = '2001:db8:0:1::25'

function summary(overrides: Partial<DeviceHostSummary> = {}): HostSummaryView {
  return {
    hostId: HOST_ID,
    fqdn: 'abcdef.dsh.example.com',
    ipv6: IPV6,
    port: 3080,
    online: true,
    lastSeenAt: ISO,
    certNotAfter: null,
    probe: null,
    hasCa: false,
    ...overrides,
  }
}

describe('hostAddressView', () => {
  it('uses the IPv6 address and port, not the fqdn', () => {
    expect(hostAddressView(summary())).toEqual({
      url: 'https://[2001:db8:0:1::25]:3080/',
      text: 'https://[2001:db8:0:1::25]:3080/',
    })
  })

  it('reports the missing-address notice and no URL when ipv6 is null', () => {
    expect(hostAddressView(summary({ ipv6: null }))).toEqual({
      url: null,
      text: '主机尚未上报地址',
    })
  })

  it('reports the missing-address notice when the port is null', () => {
    expect(hostAddressView(summary({ port: null })).url).toBeNull()
  })
})

describe('hostCardModel', () => {
  it('keeps the fqdn as title and links to the IPv6 URL', () => {
    const model = hostCardModel(summary())

    expect(model.title).toBe('abcdef.dsh.example.com')
    expect(model.addressText).toBe('https://[2001:db8:0:1::25]:3080/')
    expect(model.portText).toBe('端口 3080')
    expect(model.openUrl).toBe('https://[2001:db8:0:1::25]:3080/')
    expect(model.detailUrl).toBe(`./host.html?hostId=${HOST_ID}`)
  })

  it('offers no link while the host has not reported an address', () => {
    const model = hostCardModel(summary({ ipv6: null, port: null }))

    expect(model.openUrl).toBeNull()
    expect(model.addressText).toBe('主机尚未上报地址')
    expect(model.portText).toBe('')
    expect(model.title).toBe('abcdef.dsh.example.com')
  })
})

describe('hostDetailModel', () => {
  it('opens and probes the IPv6 URL and shows it as readable text', () => {
    const model = hostDetailModel(summary())

    expect(model.openUrl).toBe('https://[2001:db8:0:1::25]:3080/')
    expect(model.addressText).toBe('https://[2001:db8:0:1::25]:3080/')
    expect(model.portText).toBe('端口 3080')
    expect(model.probeTarget).toEqual({
      fqdn: 'abcdef.dsh.example.com',
      ipv6: IPV6,
      port: 3080,
    })
  })

  it('has no open link, no address text and an unreachable probe target without ipv6', () => {
    const model = hostDetailModel(summary({ ipv6: null }))

    expect(model.openUrl).toBeNull()
    expect(model.addressText).toBe('主机尚未上报地址')
    expect(model.portText).toBe('')
    expect(model.probeTarget.ipv6).toBeNull()
  })

  it('hides the CA block when the host uploaded no root certificate', () => {
    expect(hostDetailModel(summary({ hasCa: false })).caPemUrl).toBeNull()
  })

  it('links the root certificate through the API base when hasCa is true', () => {
    expect(hostDetailModel(summary({ hasCa: true })).caPemUrl).toBe(
      `/v1/hosts/${HOST_ID}/ca.pem`,
    )
    expect(hostDetailModel(summary({ hasCa: true }), 'https://api.example.com/').caPemUrl).toBe(
      `https://api.example.com/v1/hosts/${HOST_ID}/ca.pem`,
    )
  })
})
