import {
  selectStableAddress,
  type Clock,
  type DshAdapter,
  type ListenerConfig,
  type Logger,
  type NetworkSource,
} from '@dsh-link/shared'
import { isRegistrationError } from '../ports/registration-client.js'
import type { RegistrationClient } from '../ports/registration-client.js'
import type { PluginStateMachine } from './state-machine.js'

/**
 * Address monitor, docs/CONTRACTS.md §5 / docs/ARCHITECTURE.md §3.C.1 and §3.D.
 *
 * - poll `NetworkSource.listAddresses()`, pick a stable public IPv6 with the shared
 *   `selectStableAddress` (`interface` from the plugin config is passed straight
 *   through);
 * - **debounce**: a new address is only acted on after it has been read twice in a
 *   row, so a momentary `temporary`/deprecated flap cannot rewrite DNS or the
 *   listener;
 * - ordering is fixed: report the address to the service (which rewrites the AAAA
 *   record) **first**, and only then change `webserver.host`;
 * - a failure degrades (`dns_error` / `server_unreachable`, or `config_error` when the
 *   listener write itself is rejected) but never throws out of the monitor, and never
 *   touches the applied listener config;
 * - no usable address degrades to `no_ipv6` and leaves the applied config alone.
 */

export type AddressPollOutcome =
  /** No stable global unicast IPv6 right now; nothing was changed. */
  | { readonly kind: 'no_address' }
  /** The selected address is already applied. */
  | { readonly kind: 'unchanged'; readonly address: string }
  /** A new address was read for the first time; waiting for the second confirmation. */
  | { readonly kind: 'pending'; readonly address: string; readonly previousAddress: string | null }
  /** The address was confirmed twice and applied (DNS first, listener second). */
  | { readonly kind: 'applied'; readonly address: string; readonly previousAddress: string | null }
  /** Applying failed; the applied config was left untouched. */
  | {
      readonly kind: 'failed'
      readonly address: string
      readonly stage: 'dns' | 'listener'
      readonly error: unknown
    }
  /** `listAddresses()` itself failed; nothing was changed. */
  | { readonly kind: 'error'; readonly error: unknown }

export interface AddressMonitorOptions {
  readonly network: NetworkSource
  readonly registration: RegistrationClient
  readonly dsh: DshAdapter
  readonly clock: Clock
  readonly logger?: Logger
  /** Public listener port (plugin config `port`). */
  readonly port: number
  /** Plugin config `interface`: `auto` or an interface name. */
  readonly interface?: string
  /** Host id, or `null` while unbound (no report is possible then). */
  readonly hostId: () => string | null
  readonly stateMachine?: PluginStateMachine
  /**
   * Build the complete next `ListenerConfig` for `address` from the current one.
   *
   * The orchestrator uses this to keep `publicUrl` / `trustedHosts` / certificate
   * paths in the same write, so an address change costs one listener reload instead
   * of two. Without it the monitor only rewrites `host` + `port`.
   *
   * May be asynchronous: in `certMode=local-ca` the builder re-issues the leaf
   * certificate (a new IP SAN) before the row is written, so the single listener
   * write already points at the new certificate (§15.4).
   */
  readonly buildListenerConfig?: (
    current: ListenerConfig,
    address: string,
  ) => ListenerConfig | Promise<ListenerConfig>
  /** Called after the listener config was applied successfully. */
  readonly onApplied?: (address: string) => void | Promise<void>
}

export const ADDRESS_DEBOUNCE_CONFIRMATIONS = 2

export class AddressMonitor {
  readonly #options: AddressMonitorOptions
  #appliedAddress: string | null = null
  #pendingAddress: string | null = null
  #pendingCount = 0

  constructor(options: AddressMonitorOptions) {
    this.#options = options
  }

  /** Address currently applied to the listener (as far as the monitor knows). */
  get appliedAddress(): string | null {
    return this.#appliedAddress
  }

  /** Address seen once and waiting for confirmation. */
  get pendingAddress(): string | null {
    return this.#pendingAddress
  }

  /** Seed the monitor with the listener host read at startup. */
  setAppliedAddress(address: string | null): void {
    this.#appliedAddress = address
    this.#pendingAddress = null
    this.#pendingCount = 0
  }

  /**
   * One polling cycle with the two-read debounce (§5: "连续两次读到相同新地址才处理").
   */
  async pollOnce(): Promise<AddressPollOutcome> {
    let addresses
    try {
      addresses = await this.#options.network.listAddresses()
    } catch (error) {
      this.#options.logger?.warn('dsh-link: listing network addresses failed', error)
      return { kind: 'error', error }
    }

    const selected = selectStableAddress(addresses, {
      ...(this.#options.interface === undefined ? {} : { interface: this.#options.interface }),
    })

    if (selected === null) {
      // §5: keep the original configuration, only surface the degradation.
      await this.#options.stateMachine?.degrade('no_ipv6')
      this.#options.logger?.debug('dsh-link: no stable global IPv6 address available')
      return { kind: 'no_address' }
    }

    const address = selected.address
    if (address === this.#appliedAddress) {
      await this.#options.stateMachine?.clearDegradation('no_ipv6')
      this.#resetPending()
      return { kind: 'unchanged', address }
    }

    if (address !== this.#pendingAddress) {
      this.#pendingAddress = address
      this.#pendingCount = 1
      this.#options.logger?.info(
        `dsh-link: new address ${address} seen once (applied ${this.#appliedAddress ?? 'none'}), ` +
          'waiting for the second read before changing anything',
      )
      return { kind: 'pending', address, previousAddress: this.#appliedAddress }
    }

    this.#pendingCount += 1
    if (this.#pendingCount < ADDRESS_DEBOUNCE_CONFIRMATIONS) {
      return { kind: 'pending', address, previousAddress: this.#appliedAddress }
    }

    // Keep the pending address on failure so the next poll retries the same apply
    // without needing two more reads.
    return this.#apply(address)
  }

  /**
   * Apply the current address immediately, without the two-read debounce.
   *
   * Used by the bind flow (§5: 拿到令牌 → 选地址 → 上报 → issuing_cert): the very
   * first address acquisition has no "previous" value to debounce against.
   *
   * `applyListener: false` reports the address (DNS) but leaves the listener alone,
   * so the bind flow can write the complete `webserver` row — including the freshly
   * issued certificate — in a single reload instead of two.
   */
  async acquireNow(options: { readonly applyListener?: boolean } = {}): Promise<AddressPollOutcome> {
    let addresses
    try {
      addresses = await this.#options.network.listAddresses()
    } catch (error) {
      this.#options.logger?.warn('dsh-link: listing network addresses failed', error)
      return { kind: 'error', error }
    }

    const selected = selectStableAddress(addresses, {
      ...(this.#options.interface === undefined ? {} : { interface: this.#options.interface }),
    })
    if (selected === null) {
      await this.#options.stateMachine?.degrade('no_ipv6')
      this.#options.logger?.warn('dsh-link: no stable global IPv6 address available yet')
      return { kind: 'no_address' }
    }
    if (selected.address === this.#appliedAddress) {
      await this.#options.stateMachine?.clearDegradation('no_ipv6')
      return { kind: 'unchanged', address: selected.address }
    }
    return this.#apply(selected.address, options.applyListener ?? true)
  }

  /** Run polling forever until `signal` aborts. Errors never escape. */
  async run(pollIntervalSec: number, signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      try {
        await this.#options.clock.sleep(Math.max(1, pollIntervalSec) * 1_000, signal)
      } catch {
        return
      }
      if (signal.aborted) return
      const outcome = await this.pollOnce()
      if (outcome.kind === 'failed') {
        this.#options.logger?.warn(
          `dsh-link: applying address ${outcome.address} failed at ${outcome.stage}`,
          outcome.error,
        )
      }
    }
  }

  async #apply(address: string, applyListener = true): Promise<AddressPollOutcome> {
    const { registration, logger, stateMachine } = this.#options
    const hostId = this.#options.hostId()
    if (hostId === null) {
      return { kind: 'failed', address, stage: 'dns', error: new Error('host is not bound') }
    }

    // 1) DNS first: the AAAA record must point at the new address before the listener
    //    starts serving on it, otherwise the phone resolves to a dead endpoint.
    try {
      const report = await registration.updateAddress(hostId, {
        ipv6: address,
        port: this.#options.port,
      })
      logger?.info(
        `dsh-link: address ${address} reported (changed=${report.changed}, ttl=${report.ttl})`,
      )
      await stateMachine?.clearDegradation('dns_error')
      await stateMachine?.clearDegradation('server_unreachable')
    } catch (error) {
      const reason = degradationFor(addressFailure(error))
      await stateMachine?.degrade(reason)
      logger?.warn(`dsh-link: reporting address ${address} failed (${reason})`, error)
      return { kind: 'failed', address, stage: 'dns', error }
    }

    // 2) Only then move the listener (unless the caller wants to batch it with the
    //    certificate paths, as the bind flow does).
    if (applyListener) {
      try {
        await this.#applyListener(address)
      } catch (error) {
        // §10.3: a rejected local configuration is `config_error`, not an outage.
        await stateMachine?.degrade('config_error')
        logger?.warn(`dsh-link: applying listener host ${address} failed`, error)
        return { kind: 'failed', address, stage: 'listener', error }
      }
      try {
        await stateMachine?.clearDegradation('config_error')
      } catch (error) {
        logger?.warn('dsh-link: persisting the cleared config_error mark failed', error)
      }
    }

    const previous = this.#appliedAddress
    this.#appliedAddress = address
    this.#resetPending()
    await stateMachine?.clearDegradation('no_ipv6')
    try {
      await this.#options.onApplied?.(address)
    } catch (error) {
      logger?.warn('dsh-link: onApplied hook failed', error)
    }
    return { kind: 'applied', address, previousAddress: previous }
  }

  async #applyListener(address: string): Promise<void> {
    const current = await this.#options.dsh.readListenerConfig()
    const next = await (this.#options.buildListenerConfig?.(current, address) ?? {
      ...current,
      host: address,
      port: this.#options.port,
    })
    await this.#options.dsh.applyListenerConfig(next)
  }

  #resetPending(): void {
    this.#pendingAddress = null
    this.#pendingCount = 0
  }
}

function addressFailure(error: unknown): 'network' | 'other' {
  if (!isRegistrationError(error)) return 'other'
  return error.kind === 'network' || error.kind === 'timeout' ? 'network' : 'other'
}

function degradationFor(failure: 'network' | 'other'): 'server_unreachable' | 'dns_error' {
  return failure === 'network' ? 'server_unreachable' : 'dns_error'
}
