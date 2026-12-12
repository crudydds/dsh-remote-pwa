import type {
  AcmeChallengeSetResponse,
  Clock,
  DshAdapter,
  HostAddressUpdateResponse,
  HostBindingSummary,
  HostCodeCreateRequest,
  HostCodeCreateResponse,
  HostCodeTokenResponse,
  HostStatus,
  ListenerConfig,
  Logger,
  NetAddress,
  NetworkSource,
  ProbeResult,
} from '@dsh-link/shared'
import type { CertificateOutcome } from '../../src/core/acme.js'
import type { CertificateLifecycle } from '../../src/core/orchestrator.js'
import type { CodeDisplay, HostCodePresentation } from '../../src/ports/code-display.js'
import type {
  BootstrapCiphertextItem,
  BootstrapDeviceKey,
  CertificateReport,
  RegistrationClient,
} from '../../src/ports/registration-client.js'
import {
  emptyPluginState,
  stateStorePaths,
  type PersistedPluginState,
  type PersistedPluginStatePatch,
  type StateStore,
} from '../../src/ports/state-store.js'

/**
 * Deterministic fakes for every port the core touches.
 *
 * They record calls in `events` so tests can assert ordering (DNS before listener)
 * without any network, filesystem or DSH API.
 */

export const FIXED_START_MS = Date.UTC(2026, 0, 1, 0, 0, 0)

export function abortError(): Error {
  const error = new Error('aborted')
  error.name = 'AbortError'
  return error
}

/** Virtual clock: `sleep` records the delay and advances time instead of waiting. */
export class FakeClock implements Clock {
  #now: number
  readonly sleeps: number[] = []

  constructor(startMs: number = FIXED_START_MS) {
    this.#now = startMs
  }

  now(): number {
    return this.#now
  }

  async sleep(ms: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted === true) throw abortError()
    this.sleeps.push(ms)
    this.#now += ms
  }

  advance(ms: number): void {
    this.#now += ms
  }

  /** Abort a signal after `count` sleeps, so a `run()` loop terminates. */
  stopAfter(signal: AbortController, count: number): void {
    const limit = this.sleeps.length + count
    const original = this.sleep.bind(this)
    this.sleep = async (ms: number, abortSignal?: AbortSignal): Promise<void> => {
      await original(ms, abortSignal)
      if (this.sleeps.length >= limit) signal.abort()
    }
  }
}

export interface LogEntry {
  readonly level: 'debug' | 'info' | 'warn' | 'error'
  readonly message: string
}

export class FakeLogger implements Logger {
  readonly entries: LogEntry[] = []

  debug(message: string): void {
    this.entries.push({ level: 'debug', message })
  }

  info(message: string): void {
    this.entries.push({ level: 'info', message })
  }

  warn(message: string): void {
    this.entries.push({ level: 'warn', message })
  }

  error(message: string): void {
    this.entries.push({ level: 'error', message })
  }

  messages(level?: LogEntry['level']): string[] {
    return this.entries.filter((e) => level === undefined || e.level === level).map((e) => e.message)
  }
}

export function globalAddress(address: string, networkInterface = 'en0'): NetAddress {
  return {
    interface: networkInterface,
    address,
    family: 'IPv6',
    temporary: false,
    deprecated: false,
    prefixLength: 64,
  }
}

export function temporaryAddress(address: string, networkInterface = 'en0'): NetAddress {
  return { ...globalAddress(address, networkInterface), temporary: true }
}

export class FakeNetworkSource implements NetworkSource {
  addresses: NetAddress[] = []
  error: unknown = null
  calls = 0

  async listAddresses(): Promise<NetAddress[]> {
    this.calls += 1
    if (this.error !== null) throw this.error
    return [...this.addresses]
  }
}

export interface FakeHostCodeBehaviour {
  /** Responses returned by successive `pollHostCodeToken` calls. */
  readonly polls?: readonly HostCodeTokenResponse[]
  readonly pollError?: unknown
}

const HOST_CODE_ID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const HOST_ID = '9f1c1f2e-6f3a-4b6d-9a55-2f5c8e1d7a10'

export class FakeRegistrationClient implements RegistrationClient {
  readonly events: string[] = []
  /** Shared ordering log: tests point the registration and DSH fakes at one array. */
  trace: string[] = []
  readonly calls: string[] = []
  readonly certificateReports: CertificateReport[] = []
  readonly acmeValueSets: string[][] = []

  hostCode: HostCodeCreateResponse = {
    codeId: HOST_CODE_ID,
    hostSecret: 'host-secret-value',
    hostCode: 'ABCDEFGH',
    verificationUri: 'https://api.example.test/bind',
    expiresAt: new Date(FIXED_START_MS + 300_000).toISOString(),
    pollIntervalMs: 2_000,
  }

  /** Successive poll answers; the last one repeats once exhausted. */
  polls: HostCodeTokenResponse[] = [
    { hostId: HOST_ID, subdomain: 'abc234', fqdn: 'abc234.dsh.example.test', deviceToken: 'device-token' },
  ]

  addressError: unknown = null
  addressResponse: HostAddressUpdateResponse = {
    changed: true,
    fqdn: 'abc234.dsh.example.test',
    ttl: 60,
    dnsUpdatedAt: new Date(FIXED_START_MS).toISOString(),
  }

  acmeError: unknown = null
  certificateError: unknown = null
  bindingsError: unknown = null
  statusError: unknown = null
  probeError: unknown = null

  bindings: HostBindingSummary[] = []

  /** §16.3 relay: phones that registered a bootstrap public key. */
  bootstrapDeviceKeys: BootstrapDeviceKey[] = []
  bootstrapKeysError: unknown = null
  bootstrapPutError: unknown = null
  /** Every `GET /v1/hosts/{id}/bootstrap-keys` host id, in order. */
  readonly bootstrapKeyRequests: string[] = []
  /** Every `PUT /v1/hosts/{id}/bootstrap` batch, in order. */
  readonly bootstrapPuts: Array<{ hostId: string; items: BootstrapCiphertextItem[] }> = []
  probeResult: ProbeResult = {
    status: 'reachable',
    latencyMs: 12,
    checkedAt: new Date(FIXED_START_MS).toISOString(),
    source: 'prober',
  }

  status: HostStatus = {
    hostId: HOST_ID,
    subdomain: 'abc234',
    fqdn: 'abc234.dsh.example.test',
    ipv6: '2001:db8::1',
    port: 3080,
    lastSeenAt: new Date(FIXED_START_MS).toISOString(),
    certNotBefore: new Date(FIXED_START_MS).toISOString(),
    certNotAfter: new Date(FIXED_START_MS + 90 * 86_400_000).toISOString(),
    probe: null,
    bindings: 1,
  }

  #pollIndex = 0

  async createHostCode(input: HostCodeCreateRequest = {}): Promise<HostCodeCreateResponse> {
    this.events.push('host-code-create')
    this.calls.push(`createHostCode:${input.hostName ?? ''}`)
    return this.hostCode
  }

  async pollHostCodeToken(codeId: string, hostSecret: string): Promise<HostCodeTokenResponse> {
    this.events.push('host-code-poll')
    this.calls.push(`poll:${codeId}:${hostSecret}`)
    const index = Math.min(this.#pollIndex, this.polls.length - 1)
    this.#pollIndex += 1
    return this.polls[index]!
  }

  async updateAddress(
    hostId: string,
    report: { ipv6: string; port: number },
  ): Promise<HostAddressUpdateResponse> {
    this.events.push('dns-update')
    this.trace.push('dns-update')
    this.calls.push(`updateAddress:${hostId}:${report.ipv6}:${report.port}`)
    if (this.addressError !== null) throw this.addressError
    return this.addressResponse
  }

  async setAcmeChallenge(
    _hostId: string,
    values: readonly string[],
  ): Promise<AcmeChallengeSetResponse> {
    this.events.push('dns-present')
    this.acmeValueSets.push([...values])
    if (this.acmeError !== null) throw this.acmeError
    return { visible: true, nameservers: ['ns1.example.test'] }
  }

  async clearAcmeChallenge(): Promise<void> {
    this.events.push('dns-cleanup')
  }

  async reportCertificate(hostId: string, report: CertificateReport): Promise<void> {
    this.events.push('cert-report')
    if (this.certificateError !== null) throw this.certificateError
    this.certificateReports.push(report)
    void hostId
  }

  async getHostStatus(hostId: string): Promise<HostStatus> {
    this.events.push('status')
    this.calls.push(`status:${hostId}`)
    if (this.statusError !== null) throw this.statusError
    return this.status
  }

  async listBindings(hostId: string): Promise<HostBindingSummary[]> {
    this.events.push('bindings')
    this.calls.push(`bindings:${hostId}`)
    if (this.bindingsError !== null) throw this.bindingsError
    return this.bindings
  }

  async getBootstrapKeys(hostId: string): Promise<BootstrapDeviceKey[]> {
    // Deliberately not in `events`: the relay is orthogonal to the lifecycle order
    // the existing tests assert.
    this.bootstrapKeyRequests.push(hostId)
    if (this.bootstrapKeysError !== null) throw this.bootstrapKeysError
    return this.bootstrapDeviceKeys.map((key) => ({ ...key }))
  }

  async putBootstrapCiphertexts(
    hostId: string,
    items: readonly BootstrapCiphertextItem[],
  ): Promise<void> {
    this.bootstrapPuts.push({ hostId, items: items.map((item) => ({ ...item })) })
    if (this.bootstrapPutError !== null) throw this.bootstrapPutError
  }

  async probe(hostId: string): Promise<ProbeResult> {
    this.events.push('probe')
    if (this.probeError !== null) throw this.probeError
    void hostId
    return this.probeResult
  }

  /** Index of the first occurrence of `event` in the recorded order. */
  indexOf(event: string): number {
    return this.events.indexOf(event)
  }
}

export const DEFAULT_LISTENER_CONFIG: ListenerConfig = {
  host: '127.0.0.1',
  port: 3080,
  publicUrl: 'http://127.0.0.1:3080/',
  trustedHosts: ['localhost'],
}

export class FakeDshAdapter implements DshAdapter {
  config: ListenerConfig
  readonly events: string[] = []
  /** Shared ordering log: tests point the registration and DSH fakes at one array. */
  trace: string[] = []
  readonly applied: ListenerConfig[] = []
  readonly revocations: number[] = []
  applyError: unknown = null

  constructor(config: ListenerConfig = DEFAULT_LISTENER_CONFIG) {
    this.config = { ...config }
  }

  async readListenerConfig(): Promise<ListenerConfig> {
    this.events.push('read-listener')
    return { ...this.config, trustedHosts: [...this.config.trustedHosts] }
  }

  async applyListenerConfig(next: ListenerConfig): Promise<void> {
    this.events.push('apply-listener')
    this.trace.push('apply-listener')
    if (this.applyError !== null) throw this.applyError
    this.applied.push({ ...next, trustedHosts: [...next.trustedHosts] })
    this.config = { ...next, trustedHosts: [...next.trustedHosts] }
  }

  async revokeAllRemoteSessions(): Promise<void> {
    this.events.push('revoke-sessions')
    this.revocations.push(this.revocations.length + 1)
  }
}

export class MemoryStateStore implements StateStore {
  readonly paths = stateStorePaths('/tmp/dsh-link-memory-home/dsh-link')
  state: PersistedPluginState | null = null
  hostToken: string | null = null
  accountKey: string | null = null
  certificate: { certPem: string; keyPem: string } | null = null
  /** The local CA pair (§15.4). */
  ca: { certPem: string; keyPem: string } | null = null
  readonly writes: string[] = []

  async ensureRoot(): Promise<void> {}

  async readState(): Promise<PersistedPluginState | null> {
    return this.state
  }

  async writeState(state: PersistedPluginState): Promise<void> {
    this.writes.push('state')
    this.state = state
  }

  async updateState(patch: PersistedPluginStatePatch): Promise<PersistedPluginState> {
    this.writes.push('state')
    const current = this.state ?? emptyPluginState(FIXED_START_MS)
    const next: PersistedPluginState = {
      ...current,
      ...patch,
      version: current.version,
      updatedAt: new Date(FIXED_START_MS).toISOString(),
    }
    this.state = next
    return next
  }

  async readHostToken(): Promise<string | null> {
    return this.hostToken
  }

  async writeHostToken(token: string): Promise<void> {
    this.writes.push('token')
    this.hostToken = token
  }

  async clearHostToken(): Promise<void> {
    this.hostToken = null
  }

  async readAccountKey(): Promise<string | null> {
    return this.accountKey
  }

  async writeAccountKey(pem: string): Promise<void> {
    this.writes.push('account-key')
    this.accountKey = pem
  }

  async readCertificate(): Promise<{ certPem: string; keyPem: string } | null> {
    return this.certificate
  }

  async writeCertificate(certPem: string, keyPem: string): Promise<void> {
    this.writes.push('certificate')
    this.certificate = { certPem, keyPem }
  }

  async readCaPem(): Promise<string | null> {
    return this.ca?.certPem ?? null
  }

  async readCaKeyPem(): Promise<string | null> {
    return this.ca?.keyPem ?? null
  }

  async writeCa(caPem: string, caKeyPem: string): Promise<void> {
    this.writes.push('ca')
    this.ca = { certPem: caPem, keyPem: caKeyPem }
  }
}

export class FakeCodeDisplay implements CodeDisplay {
  readonly shown: HostCodePresentation[] = []
  clears = 0
  error: unknown = null

  async showHostCode(presentation: HostCodePresentation): Promise<void> {
    if (this.error !== null) throw this.error
    this.shown.push(presentation)
  }

  async clearHostCode(): Promise<void> {
    this.clears += 1
  }
}

export class FakeCertificateManager implements CertificateLifecycle {
  #notAfter: Date
  calls = 0
  renewed = true
  error: unknown = null
  /** When set, the outcome carries a CA certificate (`certMode=local-ca`, §15.4). */
  caPem: string | undefined = undefined

  constructor(notAfter: Date = new Date(FIXED_START_MS + 90 * 86_400_000)) {
    this.#notAfter = notAfter
  }

  async ensureCertificateForHost(): Promise<CertificateOutcome> {
    this.calls += 1
    if (this.error !== null) throw this.error
    return {
      renewed: this.renewed,
      domain: 'abc234.dsh.example.test',
      material: {
        certPem: '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n',
        keyPem: '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n',
        notBefore: new Date(FIXED_START_MS).toISOString() === '' ? new Date() : new Date(FIXED_START_MS),
        notAfter: this.#notAfter,
      },
      ...(this.caPem === undefined ? {} : { caPem: this.caPem }),
    }
  }
}
