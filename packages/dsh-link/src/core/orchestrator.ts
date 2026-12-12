import {
  type CertMode,
  type Clock,
  type DegradationReason,
  type DshAdapter,
  type HostBindingSummary,
  type HostStatus,
  type ListenerConfig,
  type Logger,
  type NetworkSource,
  type PluginConfig,
  type PluginState,
  type ProbeResult,
} from '@dsh-link/shared'
import { hostCodeQrPayload, type CodeDisplay, type HostCodePresentation } from '../ports/code-display.js'
import { isRegistrationError, type RegistrationClient } from '../ports/registration-client.js'
import type {
  HostIdentity,
  PersistedCertificateInfo,
  StateStore,
} from '../ports/state-store.js'
import type { CertificateOutcome } from './acme.js'
import { AddressMonitor, type AddressPollOutcome } from './address-monitor.js'
import { BootstrapReporter } from './bootstrap.js'
import { formatPublicUrl } from './config-plan.js'
import { fingerprintOfPem } from './local-ca.js'
import { Heartbeat, pollHostCodeClaim, type HostCodeClaim } from './registration.js'
import { PluginStateMachine } from './state-machine.js'
import { BINDINGS_SYNC_INTERVAL_MS } from './registration.js'

/**
 * Host lifecycle orchestrator, docs/CONTRACTS.md §5.
 *
 * ```
 * start → unbound | (token+identity) bound … ready
 * bind  → awaiting_approval → bound → issuing_cert → ready
 * ready → (address change | renewal) → issuing_cert → ready
 * unbind / revoke → unbound
 * ```
 *
 * Everything the orchestrator needs is injected (`Clock`, `Logger`, ports), so the
 * whole lifecycle — including the timers — runs deterministically in tests. The DSH
 * adapter only wires concrete implementations and forwards `status()` to the card.
 */

/** The slice of the certificate manager the orchestrator needs (easy to fake). */
export interface CertificateLifecycle {
  ensureCertificateForHost(): Promise<CertificateOperationOutcome>
  /**
   * Tell the manager which address the listener serves, §15.4.
   *
   * The local CA needs it to decide whether the stored leaf still covers the
   * current IPv6 (an address change forces a reissue). The ACME manager knows
   * nothing about addresses, so it simply does not implement this.
   */
  setAppliedIpv6?(ipv6: string | null): void
}

/**
 * The DSH launch token the adapter captured, docs/CONTRACTS.md §16.3.
 *
 * The token lives in memory only (`src/dsh/bootstrap-token.ts`); the core asks for
 * it but never persists it. `refresh` is optional: it lets the orchestrator ask
 * the adapter for a token that DSH has not produced yet (before a report attempt),
 * which is how "address changes → retry" works when the token arrived late.
 */
export interface LaunchTokenPort {
  /** The token captured so far, or `null`. */
  token(): string | null
  /** Try to capture one now (event or owner API); resolves to `null` when none. */
  refresh?(): Promise<string | null>
}

/**
 * The outcome of a certificate operation.
 *
 * `certMode=local-ca` additionally returns the CA certificate, so the card can
 * show its fingerprint (§15.4).
 */
export interface CertificateOperationOutcome extends CertificateOutcome {
  /** The CA certificate in PEM form; absent in `certMode=acme`. */
  readonly caPem?: string
}

export interface HostOrchestratorOptions {
  readonly config: PluginConfig
  readonly store: StateStore
  readonly registration: RegistrationClient
  readonly dsh: DshAdapter
  readonly network: NetworkSource
  /**
   * The ACME certificate manager.
   *
   * Only used in `certMode=acme`. In `certMode=local-ca` the orchestrator uses
   * {@link HostOrchestratorOptions.localCa} instead and never touches the ACME
   * path — no DNS challenge, no account, no network.
   */
  readonly acme: CertificateLifecycle
  /**
   * The local-CA certificate manager (§15.4).
   *
   * Only used in `certMode=local-ca` (the default). The ACME path never calls it.
   */
  readonly localCa?: CertificateLifecycle
  readonly codeDisplay: CodeDisplay
  readonly clock: Clock
  readonly logger: Logger
  /**
   * The launch token captured by the DSH adapter, §16.3.
   *
   * Optional so a composition without the DSH event still runs: the relay is then
   * simply never attempted (the card shows the waiting hint).
   */
  readonly launchToken?: LaunchTokenPort
  /** Reported as `clientVersion` when creating a host code. */
  readonly version?: string
  /** Reported as `hostName` when creating a host code. */
  readonly hostName?: string
  /** Quiet period between renewal checks. Default 6 h. */
  readonly certCheckIntervalMs?: number
  /** Binding list sync interval. Default 60 s (architecture §3.D). */
  readonly bindingsSyncIntervalMs?: number
  /** Injected for tests; otherwise built from the state store. */
  readonly stateMachine?: PluginStateMachine
}

export const DEFAULT_CERT_CHECK_INTERVAL_MS = 6 * 60 * 60 * 1_000

/**
 * The degradation reason for a failed local CA operation, §15.4.
 *
 * `ca_error` is part of the shared `DEGRADATION_REASONS`; `satisfies` (rather than a
 * cast) makes the shared schema the single source of truth — removing the value
 * there becomes a compile error here instead of a silently unpersistable mark.
 */
export const CA_ERROR_REASON = 'ca_error' satisfies DegradationReason

/** The degradation reason for a failed ACME operation (unchanged, §5). */
export const ACME_ERROR_REASON = 'acme_error' satisfies DegradationReason

/** The certificate mode this orchestrator runs in (§15.2/§15.4). */
export function certModeOf(config: PluginConfig): CertMode {
  // The shared schema defaults `certMode` to `local-ca`; a config written before
  // §15 has no field at all, which must keep meaning `local-ca`.
  return config.certMode ?? 'local-ca'
}

export interface PluginStatusSnapshot {
  readonly state: PluginState
  readonly degradation: readonly DegradationReason[]
  readonly bound: boolean
  readonly host: HostIdentity | null
  readonly hostCode: HostCodePresentation | null
  readonly address: string | null
  readonly port: number
  readonly publicUrl: string | null
  readonly certificate: PersistedCertificateInfo | null
  readonly bindings: readonly HostBindingSummary[]
  readonly lastHeartbeatAt: string | null
  readonly lastError: string | null
  readonly server: string
  /**
   * Short SHA-256 fingerprint of the local CA certificate, §15.4.
   *
   * `null` in `certMode=acme` (the public chain is already trusted) and while the
   * CA cannot be read.
   */
  readonly caFingerprint: string | null
  /**
   * The URL the phone downloads the root certificate from, §15.3.
   *
   * `null` while the host is unbound or in `certMode=acme`.
   */
  readonly caDownloadUrl: string | null
  /**
   * The alternate launch link the card shows as a link/QR, §16.3.
   *
   * `<PUBLIC_URL>/app/#bootstrap=<hostId>.<token>` — the token travels in the
   * **fragment**, so it never reaches the registration service's request log.
   * `null` while the host is unbound or DSH has not produced a launch token yet.
   */
  readonly bootstrapUrl: string | null
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export class HostOrchestrator {
  readonly #options: HostOrchestratorOptions
  #machine: PluginStateMachine
  #monitor: AddressMonitor
  #heartbeat: Heartbeat
  #identity: HostIdentity | null = null
  #hostCode: HostCodePresentation | null = null
  #bindings: HostBindingSummary[] = []
  #certificate: PersistedCertificateInfo | null = null
  #lastHeartbeatAt: number | null = null
  #lastError: string | null = null
  /** Cancels the polling of an in-flight `bind()` (unbind / revoke win the race). */
  #bindAbort: AbortController | null = null
  /**
   * Short SHA-256 fingerprint of the local CA certificate (§15.4).
   *
   * Read from the CA that actually signed the leaf, so the card shows the
   * certificate the phone has to trust — not a freshly generated one.
   */
  #caFingerprint: string | null = null
  /**
   * The DSH launch token captured by the adapter, §16.3.
   *
   * Memory only: never written to the state directory, never logged. It is used to
   * render the alternate launch link and to encrypt the relay for the phones.
   */
  #launchToken: string | null = null
  readonly #bootstrapReporter: BootstrapReporter

  constructor(options: HostOrchestratorOptions) {
    this.#options = options
    const { store, logger } = options
    this.#bootstrapReporter = new BootstrapReporter({
      registration: options.registration,
      logger,
    })
    this.#machine =
      options.stateMachine ?? new PluginStateMachine({ store, ...(logger === undefined ? {} : { logger }) })
    this.#monitor = new AddressMonitor({
      network: options.network,
      registration: options.registration,
      dsh: options.dsh,
      clock: options.clock,
      logger,
      port: options.config.port,
      interface: options.config.interface,
      hostId: () => this.#identity?.hostId ?? null,
      stateMachine: this.#machine,
      buildListenerConfig: (current, address) => this.#listenerConfigForAddress(current, address),
      onApplied: (address) => {
        this.#lastError = null
        this.#certificateManager().setAppliedIpv6?.(address)
        // §16.3: an address change is one of the two retry triggers for the relay.
        this.#queueBootstrapReport()
      },
    })
    this.#heartbeat = new Heartbeat({
      client: options.registration,
      clock: options.clock,
      hostId: () => this.#identity?.hostId ?? null,
      logger,
      onStatus: async (status) => {
        this.#lastHeartbeatAt = options.clock.now()
        this.#certificate =
          status.certNotBefore !== null && status.certNotAfter !== null
            ? { notBefore: status.certNotBefore, notAfter: status.certNotAfter }
            : this.#certificate
        // The service answered: the outage mark no longer applies. Awaited so the write
        // cannot race a concurrent transition, and a failed write is logged instead of
        // becoming an unhandled rejection.
        await this.#machine.clearDegradation('server_unreachable').catch((error: unknown) => {
          logger.warn('dsh-link: persisting the cleared server_unreachable mark failed', error)
        })
      },
    })
  }

  get state(): PluginState {
    return this.#machine.state
  }

  get identity(): HostIdentity | null {
    return this.#identity
  }

  /* ---------------------------------------------------------------- *
   * Startup
   * ---------------------------------------------------------------- */

  /**
   * Read the state directory and bring the plugin to a usable state:
   *
   * - no token → `unbound` (leftovers are cleaned up);
   * - token + identity, rejected by the service (`401/403/404`) → `unbound` +
   *   `revoked`;
   * - token + identity, service unreachable → stay bound, degrade
   *   `server_unreachable` (an outage must never forget the host);
   * - persisted `ready` → re-apply the listener rows once.
   */
  async restore(): Promise<PluginStatusSnapshot> {
    const { store, logger } = this.#options
    const persisted = await store.readState()

    if (this.#options.stateMachine === undefined) {
      this.#machine = new PluginStateMachine({
        store,
        ...(logger === undefined ? {} : { logger }),
        initialState: persisted?.state ?? 'unbound',
        initialDegradation: persisted?.degradation ?? [],
      })
      this.#rebindStateMachine()
    }
    this.#certificate = persisted?.certificate ?? null

    const token = await store.readHostToken()
    const identity = persisted?.host ?? null
    if (token === null || identity === null) {
      if (token !== null) await store.clearHostToken()
      if (identity !== null) await store.updateState({ host: null })
      await this.#forceUnbound()
      return this.status()
    }

    this.#identity = identity
    try {
      await this.#options.registration.getHostStatus(identity.hostId)
      await this.#machine.clearDegradation('server_unreachable')
      await this.#machine.clearDegradation('revoked')
      this.#lastHeartbeatAt = this.#options.clock.now()
    } catch (error) {
      this.#lastError = errorMessage(error)
      if (isRegistrationError(error) && error.tokenRejected) {
        logger.warn(`dsh-link: stored host token rejected (${error.kind}), unbinding`)
        await store.clearHostToken()
        await store.updateState({ host: null })
        this.#identity = null
        await this.#forceUnbound()
        await this.#machine.degrade('revoked')
        return this.status()
      }
      logger.warn('dsh-link: registration service unreachable at startup', error)
      await this.#machine.degrade('server_unreachable')
    }

    await this.#enterBound()
    await this.#seedAppliedAddress()

    if (this.#machine.state === 'ready') {
      // The DSH process may have restarted in the meantime: re-assert the rows.
      const applied = await this.#applyListenerConfig()
      if (!applied) logger.warn('dsh-link: could not re-apply the listener configuration')
    }

    await this.syncBindings()
    // §16.3: a token captured while the host was unbound is relayed now.
    await this.#reportBootstrap()
    return this.status()
  }

  /* ---------------------------------------------------------------- *
   * Binding
   * ---------------------------------------------------------------- */

  /**
   * Device authorization flow (§5 / architecture §3.B):
   * request a host code → show it → poll until claimed → persist the token →
   * acquire the address → report it → issue the certificate → apply → ready.
   */
  async bind(): Promise<PluginStatusSnapshot> {
    const { store, logger, registration } = this.#options
    if (this.#identity !== null) return this.status()
    if (this.#machine.state !== 'unbound') await this.#forceUnbound()

    const created = await registration.createHostCode({
      ...(this.#options.hostName === undefined ? {} : { hostName: this.#options.hostName }),
      ...(this.#options.version === undefined ? {} : { clientVersion: this.#options.version }),
    })
    const presentation: HostCodePresentation = {
      codeId: created.codeId,
      hostCode: created.hostCode,
      verificationUri: created.verificationUri,
      qrPayload: hostCodeQrPayload(created.verificationUri, created.hostCode),
      expiresAt: created.expiresAt,
    }
    this.#hostCode = presentation
    await this.#options.codeDisplay.showHostCode(presentation)
    await this.#machine.transition('awaiting_approval')

    let claim: HostCodeClaim
    // §5 bind flow is cancellable: `unbind()` / `revokeAllDevices()` abort the poll and
    // win the race, so a late claim can never resurrect a binding the user just dropped.
    const bindAbort = new AbortController()
    this.#bindAbort = bindAbort
    try {
      claim = await pollHostCodeClaim({
        client: registration,
        codeId: created.codeId,
        hostSecret: created.hostSecret,
        expiresAt: created.expiresAt,
        clock: this.#options.clock,
        signal: bindAbort.signal,
        ...(logger === undefined ? {} : { logger }),
      })
      if (bindAbort.signal.aborted) {
        logger.debug('dsh-link: bind cancelled after the phone approved, ignoring the claim')
        await this.#clearHostCode()
        return this.status()
      }
    } catch (error) {
      if (bindAbort.signal.aborted) {
        // Cancelled on purpose: no `unbound` transition and no `revoked` mark may
        // overwrite whatever the user moved to (unbind already did its own cleanup).
        logger.debug('dsh-link: host code polling cancelled')
        await this.#clearHostCode()
        return this.status()
      }
      logger.warn('dsh-link: host code was not claimed', error)
      await this.#clearHostCode()
      await this.#forceUnbound()
      if (isRegistrationError(error)) {
        await this.#machine.degrade('revoked')
      }
      throw error
    } finally {
      if (this.#bindAbort === bindAbort) this.#bindAbort = null
    }

    await store.writeHostToken(claim.deviceToken)
    this.#identity = { hostId: claim.hostId, subdomain: claim.subdomain, fqdn: claim.fqdn }
    await store.updateState({ host: this.#identity })
    await this.#clearHostCode()
    await this.#machine.clearDegradation('revoked')
    await this.#machine.transition('bound')
    this.#heartbeat.reset()
    logger.info(`dsh-link: bound as ${claim.fqdn}`)

    // §5: 选地址 → 上报 → issuing_cert. Without an address there is nothing to issue
    // a certificate for, so stay `bound` and only surface `no_ipv6`. The listener is
    // written once, together with the certificate, to avoid two reload outages.
    const acquired = await this.#monitor.acquireNow({ applyListener: false })
    if (acquired.kind === 'applied' || acquired.kind === 'unchanged') {
      await this.#issueCertificate()
    } else if (acquired.kind === 'no_address') {
      await this.#machine.degrade('no_ipv6')
    }
    await this.syncBindings()
    // §16.3: the freshly bound host gets the captured token relayed right away.
    await this.#reportBootstrap()
    return this.status()
  }

  /** Unbind: drop the token and identity locally, back to `unbound`. */
  async unbind(): Promise<PluginStatusSnapshot> {
    const { store } = this.#options
    this.#abortBind()
    await this.#clearHostCode()
    await store.clearHostToken()
    await store.updateState({ host: null })
    this.#identity = null
    this.#bindings = []
    this.#certificate = null
    this.#monitor.setAppliedAddress(null)
    await this.#forceUnbound()
    await this.#machine.clearDegradation('revoked')
    return this.status()
  }

  /**
   * Revoke every remote DSH browser session (method II, architecture §6) and go back
   * to `unbound`: the host token is dropped together with the bindings.
   */
  async revokeAllDevices(): Promise<PluginStatusSnapshot> {
    const { store } = this.#options
    this.#abortBind()
    await this.#options.dsh.revokeAllRemoteSessions()
    await this.#clearHostCode()
    await store.clearHostToken()
    await store.updateState({ host: null })
    this.#identity = null
    this.#bindings = []
    this.#certificate = null
    this.#monitor.setAppliedAddress(null)
    await this.#forceUnbound()
    await this.#machine.degrade('revoked')
    return this.status()
  }

  /* ---------------------------------------------------------------- *
   * Runtime ticks
   * ---------------------------------------------------------------- */

  /** One address polling cycle (debounced). Never throws. */
  async tickAddress(): Promise<AddressPollOutcome> {
    const outcome = await this.#monitor.pollOnce()
    if (outcome.kind === 'failed') {
      this.#lastError = `address apply failed at ${outcome.stage}: ${errorMessage(outcome.error)}`
    }
    return outcome
  }

  /** Sync the phone binding list (architecture §3.D: every 60 s). */
  async syncBindings(): Promise<HostBindingSummary[]> {
    const identity = this.#identity
    if (identity === null) {
      this.#bindings = []
      return this.#bindings
    }
    try {
      this.#bindings = await this.#options.registration.listBindings(identity.hostId)
    } catch (error) {
      this.#lastError = errorMessage(error)
      this.#options.logger.debug('dsh-link: syncing bindings failed', error)
    }
    return this.#bindings
  }

  /** One heartbeat (`GET /v1/hosts/{id}/status`); returns `false` on failure. */
  async beat(): Promise<boolean> {
    const ok = await this.#heartbeat.beat()
    if (!ok) this.#lastError = 'heartbeat failed'
    return ok
  }

  /**
   * Renewal check: renew when fewer than `renewBeforeDays` remain, then reload the
   * `webserver` row (`architecture §3.D`). Also retries a pending `issuing_cert`.
   */
  async checkCertificate(): Promise<{ renewed: boolean; ok: boolean }> {
    if (this.#identity === null) return { renewed: false, ok: false }
    const state = this.#machine.state
    if (state === 'issuing_cert' || state === 'bound') {
      // `issuing_cert` retries a half-finished issuance and `bound` has no applied
      // listener yet, so both must go *through* the issuing transition. Renewing from
      // `bound` on the `ready` path would reload the listener while the state still
      // claimed `bound`, i.e. report something that is not true.
      if (state === 'bound' && this.#monitor.appliedAddress === null) {
        // No address to serve yet: stay `bound` (already marked `no_ipv6`).
        return { renewed: false, ok: false }
      }
      const ok = await this.#issueCertificate()
      return { renewed: ok, ok }
    }
    if (state !== 'ready') {
      return { renewed: false, ok: false }
    }
    try {
      const outcome = await this.#ensureCertificate()
      this.#recordCertificate(outcome)
      if (!outcome.renewed) return { renewed: false, ok: true }
      await this.#machine.clearDegradation(this.#certErrorReason)
      const applied = await this.#applyListenerConfig()
      this.#options.logger.info(
        `dsh-link: certificate renewed for ${outcome.domain} ` +
          `(valid until ${outcome.material.notAfter.toISOString()})`,
      )
      return { renewed: true, ok: applied }
    } catch (error) {
      this.#lastError = errorMessage(error)
      this.#options.logger.error('dsh-link: certificate renewal failed', error)
      await this.#machine.degrade(this.#certErrorReason)
      return { renewed: false, ok: false }
    }
  }

  /** Run every background loop until `signal` aborts. */
  async run(signal: AbortSignal): Promise<void> {
    await Promise.all([
      this.#monitor.run(this.#options.config.addressPollSec, signal),
      this.#heartbeat.run(signal),
      this.#loop(signal, this.#options.bindingsSyncIntervalMs ?? BINDINGS_SYNC_INTERVAL_MS, () =>
        this.syncBindings(),
      ),
      this.#loop(signal, this.#options.certCheckIntervalMs ?? DEFAULT_CERT_CHECK_INTERVAL_MS, () =>
        this.checkCertificate(),
      ),
    ])
  }

  /** Server-side reachability probe for the settings card. */
  async probe(): Promise<ProbeResult> {
    const identity = this.#identity
    if (identity === null) throw new Error('dsh-link: host is not bound')
    return this.#options.registration.probe(identity.hostId)
  }

  /**
   * Adopt the launch token the DSH adapter captured, §16.3.
   *
   * Called once per *change* (the token rotates only when the DSH process
   * restarts). The value is memory only; a changed token triggers one relay
   * attempt. Failures never propagate — the card and the rest of the lifecycle
   * are unaffected.
   */
  async setLaunchToken(token: string | null): Promise<void> {
    if (token === null || token === '') return
    const changed = token !== this.#launchToken
    this.#launchToken = token
    if (changed) await this.#reportBootstrap()
  }

  /**
   * Retry the relay now (address change / explicit retry), §16.3.
   *
   * Never throws: a failed attempt is logged once and retried on the next token or
   * address change.
   */
  async reportBootstrap(): Promise<void> {
    await this.#reportBootstrap()
  }

  /** Latest `HostStatus` for the card, when the server is reachable. */
  async hostStatus(): Promise<HostStatus | null> {
    const identity = this.#identity
    if (identity === null) return null
    try {
      return await this.#options.registration.getHostStatus(identity.hostId)
    } catch (error) {
      this.#lastError = errorMessage(error)
      return null
    }
  }

  /** Snapshot for the settings card / `status()` remote method. */
  status(): PluginStatusSnapshot {
    const address = this.#monitor.appliedAddress
    return {
      state: this.#machine.state,
      degradation: this.#machine.degradation,
      bound: this.#identity !== null,
      host: this.#identity,
      hostCode: this.#hostCode,
      address,
      port: this.#options.config.port,
      publicUrl: address === null ? null : formatPublicUrl(address, this.#options.config.port),
      certificate: this.#certificate,
      bindings: [...this.#bindings],
      lastHeartbeatAt:
        this.#lastHeartbeatAt === null
          ? null
          : new Date(this.#lastHeartbeatAt).toISOString(),
      lastError: this.#lastError,
      server: this.#options.config.server,
      caFingerprint: this.#caFingerprint,
      caDownloadUrl: this.#caDownloadUrl(),
      bootstrapUrl: this.#bootstrapUrl(),
    }
  }

  /**
   * The URL the phone downloads the root certificate from (§15.3).
   *
   * The endpoint is served by the registration service over its own true
   * certificate, so the download works before the phone trusts the CA.
   */
  #caDownloadUrl(): string | null {
    if (certModeOf(this.#options.config) !== 'local-ca') return null
    const identity = this.#identity
    if (identity === null) return null
    return `${this.#options.config.server.replace(/\/+$/, '')}/v1/hosts/${encodeURIComponent(identity.hostId)}/ca.pem`
  }

  /**
   * The alternate launch link the card shows, §16.3.
   *
   * The token sits in the **fragment**, so the browser never sends it to the
   * registration service and it never appears in a server access log.
   */
  #bootstrapUrl(): string | null {
    const identity = this.#identity
    if (identity === null) return null
    const token = this.#currentLaunchToken()
    if (token === null) return null
    return `${this.#options.config.server.replace(/\/+$/, '')}/app/#bootstrap=${identity.hostId}.${token}`
  }

  /** The token captured so far, asking the adapter's port as the fallback. */
  #currentLaunchToken(): string | null {
    if (this.#launchToken !== null) return this.#launchToken
    const token = this.#options.launchToken?.token() ?? null
    if (token === null || token === '') return null
    this.#launchToken = token
    return token
  }

  /**
   * One relay attempt, §16.3.
   *
   * Silent when there is nothing to do (unbound, or no token yet) and when the
   * phones have no keys: neither is a degradation. An adapter port that can pull a
   * token (`refresh`) is asked before giving up, which is how a token that only
   * appears later still reaches the phones.
   */
  async #reportBootstrap(): Promise<void> {
    const identity = this.#identity
    if (identity === null) return
    let token = this.#currentLaunchToken()
    if (token === null) {
      const refresh = this.#options.launchToken?.refresh
      if (refresh === undefined) return
      try {
        token = await refresh()
      } catch (error) {
        // Fixed text only: the adapter already scrubs its own diagnostics.
        this.#options.logger.debug(
          `dsh-link: pulling the DSH launch token failed (${error instanceof Error ? error.name : typeof error})`,
        )
        return
      }
      if (token === null || token === '') return
      this.#launchToken = token
    }
    await this.#bootstrapReporter.report(identity.hostId, token)
  }

  /** Fire-and-forget relay for synchronous callbacks (`onApplied`). */
  #queueBootstrapReport(): void {
    void this.#reportBootstrap().catch((error: unknown) => {
      this.#options.logger.debug('dsh-link: the launch-token relay could not start', error)
    })
  }

  /* ---------------------------------------------------------------- *
   * Internals
   * ---------------------------------------------------------------- */

  async #issueCertificate(): Promise<boolean> {
    const identity = this.#identity
    if (identity === null) return false
    if (this.#machine.state !== 'issuing_cert') {
      if (!this.#machine.canTransition('issuing_cert')) {
        this.#options.logger.warn(
          `dsh-link: cannot start certificate issuance from ${this.#machine.state}`,
        )
        return false
      }
      await this.#machine.transition('issuing_cert')
    }
    try {
      const outcome = await this.#ensureCertificate()
      this.#recordCertificate(outcome)
      const applied = await this.#applyListenerConfig()
      if (!applied) return false
      await this.#machine.clearDegradation(this.#certErrorReason)
      await this.#machine.transition('ready')
      this.#options.logger.info(`dsh-link: ready at ${this.status().publicUrl ?? identity.fqdn}`)
      // §16.3: the host is ready — make sure the phones have the token ciphertext.
      await this.#reportBootstrap()
      return true
    } catch (error) {
      this.#lastError = errorMessage(error)
      this.#options.logger.error('dsh-link: certificate issuance failed', error)
      await this.#machine.degrade(this.#certErrorReason)
      return false
    }
  }

  /**
   * The certificate manager for the configured mode (§15.4).
   *
   * `local-ca` (the default) uses the local private CA and never touches the
   * network — no ACME account, no DNS-01 challenge. `acme` keeps the original
   * DNS-01 path.
   */
  async #ensureCertificate(address?: string): Promise<CertificateOperationOutcome> {
    const manager = this.#certificateManager()
    // The local CA needs to know which address the leaf must cover: an address
    // change forces a reissue (§15.4). The caller passes the new address while
    // `monitor.appliedAddress` still holds the previous one (the monitor only
    // updates it once the apply finishes), so the parameter is authoritative.
    manager.setAppliedIpv6?.(address ?? this.#monitor.appliedAddress)
    return manager.ensureCertificateForHost()
  }

  /** The manager that matches `certMode`; `local-ca` wins when both are given. */
  #certificateManager(): CertificateLifecycle {
    if (certModeOf(this.#options.config) === 'local-ca') {
      const local = this.#options.localCa
      if (local !== undefined) return local
      // No local manager was injected: fall back to the ACME one rather than
      // throwing, so an old wiring keeps working.
      return this.#options.acme
    }
    return this.#options.acme
  }

  /** The degradation reason that matches the certificate mode (§15.4). */
  get #certErrorReason(): DegradationReason {
    return certModeOf(this.#options.config) === 'local-ca' ? CA_ERROR_REASON : ACME_ERROR_REASON
  }

  async #applyListenerConfig(): Promise<boolean> {
    const address = this.#monitor.appliedAddress
    if (address === null) {
      await this.#machine.degrade('no_ipv6')
      this.#options.logger.warn('dsh-link: no address applied yet, skipping the listener write')
      return false
    }
    try {
      const current = await this.#options.dsh.readListenerConfig()
      await this.#options.dsh.applyListenerConfig(this.#listenerConfigFor(current, address))
    } catch (error) {
      this.#lastError = errorMessage(error)
      this.#options.logger.error('dsh-link: applying the listener configuration failed', error)
      // §10.3: a rejected local configuration is `config_error`, never a server outage.
      await this.#machine.degrade('config_error')
      return false
    }
    await this.#machine.clearDegradation('config_error').catch((error: unknown) => {
      this.#options.logger.warn('dsh-link: persisting the cleared config_error mark failed', error)
    })
    return true
  }

  /**
   * Build the complete next `ListenerConfig` for `address`.
   *
   * In `certMode=local-ca` the leaf certificate must be re-issued **before** the
   * listener row is written, because the row points at `cert.pem` / `key.pem` and
   * the new address needs a new IP SAN (§15.4). Doing it here keeps the whole
   * address change to **one** listener write: the row is written once, with the
   * new certificate already in place, so the phone sees a single (brief) outage
   * instead of two (§15.4 "地址变化 → 重签叶子并重写监听行").
   */
  async #listenerConfigForAddress(current: ListenerConfig, address: string): Promise<ListenerConfig> {
    await this.#reissueForAddress(address)
    return this.#listenerConfigFor(current, address)
  }

  /**
   * Re-issue the leaf certificate when the address changed (local CA only).
   *
   * The ACME path is untouched: its certificate is issued for the FQDN, which
   * does not change with the address.
   */
  async #reissueForAddress(address: string): Promise<void> {
    if (certModeOf(this.#options.config) !== 'local-ca') return
    if (this.#identity === null) return
    // The manager compares the stored leaf's IP SAN with this address; passing it
    // through avoids `#ensureCertificate()` falling back to the stale
    // `monitor.appliedAddress` (§15.4).
    try {
      const outcome = await this.#ensureCertificate(address)
      this.#recordCertificate(outcome)
      if (outcome.renewed) {
        this.#options.logger.info(
          `dsh-link: re-issued the local certificate for ${address} ` +
            `(valid until ${outcome.material.notAfter.toISOString()})`,
        )
      }
    } catch (error) {
      // A failed reissue must not block the address change: the listener moves
      // anyway and the mark surfaces on the card. The next tick retries.
      this.#lastError = errorMessage(error)
      this.#options.logger.error('dsh-link: re-issuing the local certificate failed', error)
      await this.#machine.degrade(this.#certErrorReason)
    }
  }

  /** Complete `ListenerConfig` for an address: host/port/tls/publicUrl/trustedHosts. */
  #listenerConfigFor(current: ListenerConfig, address: string): ListenerConfig {
    const port = this.#options.config.port
    const trustedHosts = [...current.trustedHosts]
    const fqdn = this.#identity?.fqdn
    if (fqdn !== undefined && !trustedHosts.includes(fqdn)) trustedHosts.push(fqdn)
    return {
      ...current,
      host: address,
      port,
      certFile: this.#options.store.paths.certFile,
      keyFile: this.#options.store.paths.keyFile,
      publicUrl: formatPublicUrl(address, port),
      trustedHosts,
    }
  }

  #recordCertificate(outcome: CertificateOperationOutcome): void {
    this.#certificate = {
      notBefore: outcome.material.notBefore.toISOString(),
      notAfter: outcome.material.notAfter.toISOString(),
    }
    // The local CA reports its certificate; the fingerprint the card shows must
    // be the one the phone has to trust (§15.4).
    if (outcome.caPem !== undefined) {
      this.#caFingerprint = fingerprintOfPem(outcome.caPem)
    }
  }

  async #enterBound(): Promise<void> {
    if (this.#machine.state === 'unbound') {
      await this.#machine.transition('awaiting_approval')
      await this.#machine.transition('bound')
      return
    }
    if (this.#machine.state === 'awaiting_approval') {
      await this.#machine.transition('bound')
    }
    // `bound`, `issuing_cert` and `ready` are restored as-is: restart is not a move.
  }

  async #forceUnbound(): Promise<void> {
    if (this.#machine.state !== 'unbound') await this.#machine.transition('unbound')
  }

  /** Cancel an in-flight `bind()` (host code polling included). No-op when idle. */
  #abortBind(): void {
    const controller = this.#bindAbort
    if (controller === null) return
    this.#bindAbort = null
    controller.abort()
  }

  async #seedAppliedAddress(): Promise<void> {
    try {
      const current = await this.#options.dsh.readListenerConfig()
      this.#monitor.setAppliedAddress(current.host)
    } catch (error) {
      this.#options.logger.debug('dsh-link: could not read the current listener config', error)
    }
  }

  async #clearHostCode(): Promise<void> {
    if (this.#hostCode === null) return
    this.#hostCode = null
    await this.#options.codeDisplay.clearHostCode()
  }

  /** Re-point the subscription-free collaborators at a freshly built state machine. */
  #rebindStateMachine(): void {
    // The monitor holds a reference to the previous machine; rebuild it in place so an
    // injected (or reloaded) machine is the one being degraded and persisted.
    this.#monitor = new AddressMonitor({
      network: this.#options.network,
      registration: this.#options.registration,
      dsh: this.#options.dsh,
      clock: this.#options.clock,
      logger: this.#options.logger,
      port: this.#options.config.port,
      interface: this.#options.config.interface,
      hostId: () => this.#identity?.hostId ?? null,
      stateMachine: this.#machine,
      buildListenerConfig: (current, address) => this.#listenerConfigForAddress(current, address),
      onApplied: () => {
        this.#lastError = null
        // §16.3: an applied listener change retries a relay that failed earlier.
        this.#queueBootstrapReport()
      },
    })
  }

  async #loop(
    signal: AbortSignal,
    intervalMs: number,
    task: () => Promise<unknown>,
  ): Promise<void> {
    while (!signal.aborted) {
      try {
        await this.#options.clock.sleep(intervalMs, signal)
      } catch {
        return
      }
      if (signal.aborted) return
      try {
        await task()
      } catch (error) {
        this.#options.logger.warn('dsh-link: background task failed', error)
      }
    }
  }
}
