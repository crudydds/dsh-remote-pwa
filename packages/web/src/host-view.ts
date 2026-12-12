/**
 * Pure view models for the host list and the host detail page (§15.5).
 *
 * The pages are plain DOM scripts that run on import, so everything that decides
 * *what* to show lives here and is unit-tested without a browser: the phone dials
 * `https://[<ipv6>]:<port>/`, `fqdn` is only the display name (§15.1).
 */
import type { DeviceHostSummary } from '@dsh-link/shared'

import { hostCaPemUrl, type HostSummaryView } from './api.js'
import { HOST_ADDRESS_MISSING_TEXT, formatHostUrl, type ProbeTarget } from './probe.js'

export { HOST_ADDRESS_MISSING_TEXT }

export interface HostAddressView {
  /** The dialled URL, or `null` when the address is not available yet. */
  readonly url: string | null
  /** Readable form of the address (or the "not reported yet" notice). */
  readonly text: string
}

export function hostAddressView(
  host: Pick<DeviceHostSummary, 'ipv6' | 'port'>,
): HostAddressView {
  const url = formatHostUrl({ ipv6: host.ipv6, port: host.port })
  return { url, text: url ?? HOST_ADDRESS_MISSING_TEXT }
}

export interface HostCardModel {
  readonly title: string
  readonly addressText: string
  readonly portText: string
  readonly openUrl: string | null
  readonly detailUrl: string
}

export function hostCardModel(host: HostSummaryView): HostCardModel {
  const address = hostAddressView(host)
  return {
    title: host.fqdn,
    addressText: address.text,
    portText: address.url === null ? '' : `端口 ${String(host.port ?? '')}`,
    openUrl: address.url,
    detailUrl: `./host.html?hostId=${encodeURIComponent(host.hostId)}`,
  }
}

export interface HostDetailModel {
  readonly title: string
  readonly addressText: string
  readonly portText: string
  readonly openUrl: string | null
  readonly probeTarget: ProbeTarget
  /** Root-certificate download URL, or `null` when the host uploaded no CA. */
  readonly caPemUrl: string | null
}

export function hostDetailModel(host: HostSummaryView, baseUrl = ''): HostDetailModel {
  const address = hostAddressView(host)
  return {
    title: host.fqdn,
    addressText: address.text,
    portText: address.url === null ? '' : `端口 ${String(host.port ?? '')}`,
    openUrl: address.url,
    probeTarget: { fqdn: host.fqdn, ipv6: host.ipv6, port: host.port },
    caPemUrl: host.hasCa ? hostCaPemUrl(host.hostId, baseUrl) : null,
  }
}
