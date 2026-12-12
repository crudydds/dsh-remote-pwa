/**
 * `DNS_PROVIDER=none` — the "no DNS" mode of docs/CONTRACTS.md §15.
 *
 * Since §15 the phone dials `https://[<ipv6>]:<port>/` directly, so the server
 * owns no DNS zone at all: every write is a no-op and the ACME TXT observation
 * is vacuously visible. The class still implements `DnsProvider` (plus the
 * `waitForTxtReport` shape the ACME route uses) so the rest of the server keeps
 * a single code path.
 */

import type { Clock, DnsProvider } from '@dsh-link/shared'

import type { TxtVisibility } from './wait.js'

export class NullDnsProvider implements DnsProvider {
  readonly name = 'none'

  /** Kept for constructor symmetry with the other adapters; nothing is timed. */
  constructor(readonly options: { clock?: Clock } = {}) {}

  async upsertAaaa(_fqdn: string, _ipv6: string, _ttl: number): Promise<void> {}

  async deleteAaaa(_fqdn: string): Promise<void> {}

  async setTxt(_fqdn: string, _values: string[]): Promise<void> {}

  async clearTxt(_fqdn: string): Promise<void> {}

  /** No DNS means nothing to propagate: the challenge is trivially "visible". */
  async waitForTxt(_fqdn: string, _values: string[], _timeoutMs: number): Promise<boolean> {
    return true
  }

  /** `DnsProviderReport`: no authoritative nameservers to report (§15.3). */
  async waitForTxtReport(
    _fqdn: string,
    _values: string[],
    _timeoutMs: number,
  ): Promise<TxtVisibility> {
    return { visible: true, nameservers: [], perNameserver: {}, missing: [] }
  }
}
