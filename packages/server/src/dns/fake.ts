import type { Clock, DnsProvider } from '@dsh-link/shared'
import { normalizeIPv6 } from '@dsh-link/shared'
import { DnsProviderError } from './errors.js'
import { systemClock } from './http.js'
import { normalizeFqdn, txtOwnerName } from './naming.js'
import type { TxtVisibility } from './wait.js'

/**
 * In-memory `DnsProvider` for tests and local runs (docs/TASKS.md T3).
 *
 * It models the two behaviours that actually matter to callers:
 *
 * 1. **record state** — `fqdn → { aaaa?, aaaaTtl?, txt: Set }`, with `setTxt`
 *    replacing the whole set (the contract of `DnsProvider.setTxt`);
 * 2. **propagation** — with `propagationDelayMs`, freshly written TXT values
 *    stay invisible to `waitForTxt` until their deadline passes, which is what
 *    makes the timeout / partial-visibility paths testable without a network.
 *
 * AAAA values are validated as *well-formed IPv6* (`normalizeIPv6`) rather than
 * global-unicast: address-class policy belongs to the domain layer
 * (docs/ARCHITECTURE.md §2), and the fake must be able to hold documentation
 * prefixes in tests. The real adapters are stricter on purpose.
 */

export type FakeDnsMethod = 'upsertAaaa' | 'deleteAaaa' | 'setTxt' | 'clearTxt' | 'waitForTxt'

export interface FakeDnsCall {
  method: FakeDnsMethod
  fqdn: string
  args: unknown[]
  at: number
}

export interface FakeRecordSeed {
  fqdn: string
  aaaa?: string
  aaaaTtl?: number
  txt?: string[]
}

export interface FakeRecordSnapshot {
  fqdn: string
  aaaa?: string
  aaaaTtl?: number
  /** Values currently visible (propagation delays applied). */
  txt: string[]
  /** Values written but not visible yet. */
  pendingTxt: string[]
}

export interface FakeDnsProviderOptions {
  clock?: Clock
  /** Delay before written TXT values become visible. Default 0 (immediate). */
  propagationDelayMs?: number
  /** Poll interval used by `waitForTxt` while waiting. Default 50 ms. */
  pollIntervalMs?: number
  /** Nameservers reported by `waitForTxtReport` / `AcmeChallenge` responses. */
  nameservers?: string[]
  /** Preloaded records. */
  records?: FakeRecordSeed[]
}

interface FakeRecordState {
  aaaa?: string
  aaaaTtl?: number
  txt: Set<string>
}

const DEFAULT_NAMESERVERS = ['ns1.fake.invalid', 'ns2.fake.invalid']

export class FakeDnsProvider implements DnsProvider {
  readonly name = 'fake'

  private readonly clock: Clock
  private readonly store = new Map<string, FakeRecordState>()
  /** `${fqdn}\u0000${value}` → epoch ms at which the value becomes visible. */
  private readonly visibleAt = new Map<string, number>()
  private readonly calls: FakeDnsCall[] = []
  private readonly failures = new Map<FakeDnsMethod, DnsProviderError[]>()
  private readonly nameservers: string[]

  private propagationDelayMs: number
  private pollIntervalMs: number

  constructor(options: FakeDnsProviderOptions = {}) {
    this.clock = options.clock ?? systemClock
    this.propagationDelayMs = options.propagationDelayMs ?? 0
    this.pollIntervalMs = options.pollIntervalMs ?? 50
    this.nameservers = [...(options.nameservers ?? DEFAULT_NAMESERVERS)]
    for (const record of options.records ?? []) this.seed(record)
  }

  // ---------------------------------------------------------------- test API

  /** Insert or merge a record without recording a call. */
  seed(record: FakeRecordSeed): this {
    const fqdn = normalizeFqdn(record.fqdn)
    const state = this.state(fqdn)
    if (record.aaaa !== undefined) state.aaaa = this.normalizeAddress(record.aaaa)
    if (record.aaaaTtl !== undefined) state.aaaaTtl = record.aaaaTtl
    for (const value of record.txt ?? []) state.txt.add(value)
    return this
  }

  /** Delete all state and recorded calls. */
  reset(): void {
    this.store.clear()
    this.visibleAt.clear()
    this.calls.length = 0
    this.failures.clear()
  }

  setPropagationDelay(ms: number): void {
    this.propagationDelayMs = ms
  }

  /** All recorded calls, oldest first. */
  get history(): readonly FakeDnsCall[] {
    return this.calls
  }

  callsFor(method: FakeDnsMethod): FakeDnsCall[] {
    return this.calls.filter((call) => call.method === method)
  }

  /** Make the next call of `method` throw (one-shot). */
  failNext(method: FakeDnsMethod, code: DnsProviderError['code'] = 'internal', message = 'injected failure'): this {
    const queue = this.failures.get(method) ?? []
    queue.push(new DnsProviderError(code, message))
    this.failures.set(method, queue)
    return this
  }

  snapshot(fqdn: string): FakeRecordSnapshot {
    const name = normalizeFqdn(fqdn)
    const state = this.store.get(name)
    const now = this.clock.now()
    const visible: string[] = []
    const pending: string[] = []
    for (const value of state?.txt ?? []) {
      const readyAt = this.visibleAt.get(visibilityKey(name, value))
      if (readyAt === undefined || readyAt <= now) visible.push(value)
      else pending.push(value)
    }
    const out: FakeRecordSnapshot = { fqdn: name, txt: visible.sort(), pendingTxt: pending.sort() }
    if (state?.aaaa !== undefined) out.aaaa = state.aaaa
    if (state?.aaaaTtl !== undefined) out.aaaaTtl = state.aaaaTtl
    return out
  }

  snapshots(): FakeRecordSnapshot[] {
    return [...this.store.keys()].sort().map((fqdn) => this.snapshot(fqdn))
  }

  // ---------------------------------------------------------------- port API

  async upsertAaaa(fqdn: string, ipv6: string, ttl: number): Promise<void> {
    this.record('upsertAaaa', fqdn, ipv6, ttl)
    const name = normalizeFqdn(fqdn)
    const state = this.state(name)
    state.aaaa = this.normalizeAddress(ipv6)
    state.aaaaTtl = ttl
  }

  async deleteAaaa(fqdn: string): Promise<void> {
    this.record('deleteAaaa', fqdn)
    const name = normalizeFqdn(fqdn)
    const state = this.store.get(name)
    if (state === undefined) return // absent record is a no-op, not an error
    delete state.aaaa
    delete state.aaaaTtl
  }

  async setTxt(fqdn: string, values: string[]): Promise<void> {
    this.record('setTxt', fqdn, values)
    this.replaceTxt(fqdn, values)
  }

  async clearTxt(fqdn: string): Promise<void> {
    this.record('clearTxt', fqdn)
    this.replaceTxt(fqdn, [])
  }

  async waitForTxt(fqdn: string, values: string[], timeoutMs: number): Promise<boolean> {
    const observation = await this.waitForTxtReport(fqdn, values, timeoutMs)
    return observation.visible
  }

  /** `TxtVisibility`-shaped observation, so callers can report NS names. */
  async waitForTxtReport(fqdn: string, values: string[], timeoutMs: number): Promise<TxtVisibility> {
    this.record('waitForTxt', fqdn, values, timeoutMs)
    const name = txtOwnerName(fqdn)
    const expected = [...new Set(values)]
    const deadline = this.clock.now() + Math.max(0, timeoutMs)

    for (;;) {
      const visible = this.visibleTxt(name)
      const missing = expected.filter((value) => !visible.includes(value))
      if (missing.length === 0) {
        return { visible: true, nameservers: this.nameservers, perNameserver: this.perNameserver(visible), missing }
      }
      const remaining = deadline - this.clock.now()
      if (remaining <= 0) {
        return { visible: false, nameservers: this.nameservers, perNameserver: this.perNameserver(visible), missing }
      }
      await this.clock.sleep(Math.min(this.pollIntervalMs, remaining))
    }
  }

  // --------------------------------------------------------------- internals

  private record(method: FakeDnsMethod, fqdn: string, ...args: unknown[]): void {
    const queue = this.failures.get(method)
    if (queue !== undefined && queue.length > 0) {
      const failure = queue.shift()
      if (failure !== undefined) throw failure
    }
    this.calls.push({ method, fqdn: normalizeFqdn(fqdn), args, at: this.clock.now() })
  }

  private state(fqdn: string): FakeRecordState {
    const existing = this.store.get(fqdn)
    if (existing !== undefined) return existing
    const created: FakeRecordState = { txt: new Set<string>() }
    this.store.set(fqdn, created)
    return created
  }

  private replaceTxt(fqdn: string, values: readonly string[]): void {
    const name = txtOwnerName(fqdn)
    const state = this.state(name)
    const target = new Set(values)
    for (const value of state.txt) {
      if (!target.has(value)) this.visibleAt.delete(visibilityKey(name, value))
    }
    const now = this.clock.now()
    for (const value of target) {
      if (!state.txt.has(value) && this.propagationDelayMs > 0) {
        this.visibleAt.set(visibilityKey(name, value), now + this.propagationDelayMs)
      }
    }
    state.txt = target
  }

  private visibleTxt(name: string): string[] {
    const state = this.store.get(name)
    if (state === undefined) return []
    const now = this.clock.now()
    const out: string[] = []
    for (const value of state.txt) {
      const readyAt = this.visibleAt.get(visibilityKey(name, value))
      if (readyAt === undefined || readyAt <= now) out.push(value)
    }
    return out
  }

  private perNameserver(values: string[]): Record<string, string[]> {
    const out: Record<string, string[]> = {}
    for (const nameserver of this.nameservers) out[nameserver] = [...values]
    return out
  }

  private normalizeAddress(ipv6: string): string {
    const normalized = normalizeIPv6(ipv6)
    if (normalized === null) {
      throw new DnsProviderError('invalid_request', `invalid IPv6 address: ${JSON.stringify(ipv6)}`)
    }
    return normalized
  }
}

function visibilityKey(fqdn: string, value: string): string {
  return `${fqdn}\u0000${value}`
}

/** Convenience factory (also re-exported from the package entry point). */
export function createFakeDnsProvider(options: FakeDnsProviderOptions = {}): FakeDnsProvider {
  return new FakeDnsProvider(options)
}
