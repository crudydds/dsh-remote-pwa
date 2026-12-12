import type { NetAddress } from './address.js'
import type { ProbeResult } from './api/hosts.js'

/**
 * Port interfaces, docs/CONTRACTS.md §4.
 *
 * `shared` only declares them; implementations live in `server/dns`, the plugin's
 * `dsh-link/src/ports` / `dsh-link/src/dsh` layers and in test fakes.
 */

export interface DnsProvider {
  readonly name: string
  upsertAaaa(fqdn: string, ipv6: string, ttl: number): Promise<void>
  deleteAaaa(fqdn: string): Promise<void>
  /** Write the `_acme-challenge.<fqdn>` TXT record set. */
  setTxt(fqdn: string, values: string[]): Promise<void>
  clearTxt(fqdn: string): Promise<void>
  /** Query the authoritative nameservers directly; true only when every value is visible. */
  waitForTxt(fqdn: string, values: string[], timeoutMs: number): Promise<boolean>
}

export interface Prober {
  probe(target: { ipv6: string; port: number; servername: string }): Promise<ProbeResult>
}

export interface DnsChallengeWriter {
  present(values: string[]): Promise<void>
  cleanup(): Promise<void>
}

export interface CertMaterial {
  certPem: string
  keyPem: string
  chainPem?: string
  notBefore: Date
  notAfter: Date
}

export interface AcmeClient {
  ensureCertificate(
    domain: string,
    dns: DnsChallengeWriter,
    opts: { renewBeforeDays: number },
  ): Promise<CertMaterial>
}

export interface ListenerConfig {
  host: string
  port: number
  certFile?: string
  keyFile?: string
  publicUrl?: string
  trustedHosts: string[]
}

export interface DshAdapter {
  readListenerConfig(): Promise<ListenerConfig>
  /** Rewrite only the affected rows, preserving every other key in each row. */
  applyListenerConfig(next: ListenerConfig): Promise<void>
  /** Method II: revoke every remote browser session of this DSH instance. */
  revokeAllRemoteSessions(): Promise<void>
}

/** Where the plugin gets its network addresses (`os.networkInterfaces()` by default). */
export interface NetworkSource {
  listAddresses(): Promise<NetAddress[]>
}

export interface Clock {
  now(): number
  sleep(ms: number, signal?: AbortSignal): Promise<void>
}

export interface Logger {
  debug(message: string, ...args: unknown[]): void
  info(message: string, ...args: unknown[]): void
  warn(message: string, ...args: unknown[]): void
  error(message: string, ...args: unknown[]): void
}
