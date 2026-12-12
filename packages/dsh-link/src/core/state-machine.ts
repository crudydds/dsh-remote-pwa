import {
  canTransitionPluginState,
  type DegradationReason,
  type Logger,
  type PluginState,
} from '@dsh-link/shared'
import type { PersistedPluginState, StateStore } from '../ports/state-store.js'

/**
 * Plugin state machine, docs/CONTRACTS.md §5.
 *
 * ```
 * unbound → awaiting_approval → bound → issuing_cert → ready
 * ```
 *
 * Degradation reasons (`no_ipv6`, `dns_error`, `acme_error`, `server_unreachable`,
 * `config_error`, `revoked`) are *marks*: they never move the state, so an already
 * applied `ready` listener is never torn down just because something degraded.
 *
 * The legality table lives in `@dsh-link/shared` (`canTransitionPluginState`) and is
 * not duplicated here.
 */

/** Thrown for a move that docs/CONTRACTS.md §5 does not allow. */
export class IllegalPluginStateTransitionError extends Error {
  readonly from: PluginState
  readonly to: PluginState

  constructor(from: PluginState, to: PluginState) {
    super(`illegal dsh-link state transition: ${from} -> ${to}`)
    this.name = 'IllegalPluginStateTransitionError'
    this.from = from
    this.to = to
  }
}

export interface PluginStateMachineOptions {
  readonly store: StateStore
  readonly logger?: Logger
  /**
   * State read back from disk at startup. Restoration is deliberately *not* a
   * transition: a process that was `ready` before a restart is still `ready`, even
   * though `ready → ready` / `ready → bound` are not legal moves.
   */
  readonly initialState?: PluginState
  readonly initialDegradation?: readonly DegradationReason[]
}

export class PluginStateMachine {
  readonly #store: StateStore
  readonly #logger: Logger | undefined
  #state: PluginState
  #degradation: Set<DegradationReason>
  /** Tail of the serialized persistence chain; every write reads memory when it runs. */
  #persistQueue: Promise<void> = Promise.resolve()

  constructor(options: PluginStateMachineOptions) {
    this.#store = options.store
    this.#logger = options.logger
    this.#state = options.initialState ?? 'unbound'
    this.#degradation = new Set(options.initialDegradation ?? [])
  }

  /** Load the persisted state (never throws on a missing or corrupt file). */
  static async load(options: {
    store: StateStore
    logger?: Logger
  }): Promise<{ machine: PluginStateMachine; persisted: PersistedPluginState | null }> {
    const persisted = await options.store.readState()
    const machine = new PluginStateMachine({
      store: options.store,
      ...(options.logger === undefined ? {} : { logger: options.logger }),
      ...(persisted === null ? {} : { initialState: persisted.state }),
      ...(persisted === null ? {} : { initialDegradation: persisted.degradation }),
    })
    return { machine, persisted }
  }

  get state(): PluginState {
    return this.#state
  }

  get degradation(): readonly DegradationReason[] {
    return [...this.#degradation]
  }

  isDegraded(reason: DegradationReason): boolean {
    return this.#degradation.has(reason)
  }

  /** True when `canTransitionPluginState(state, to)` allows the move. */
  canTransition(to: PluginState): boolean {
    return canTransitionPluginState(this.#state, to)
  }

  /**
   * Move to `to` and persist the new state.
   *
   * Memory is updated first and is the single source of truth; the write is
   * serialized (see `#persistSnapshot`), so concurrent marks cannot be lost.
   *
   * @throws IllegalPluginStateTransitionError when the move is not in §5. The state
   *   is left untouched in that case.
   */
  async transition(to: PluginState): Promise<PluginState> {
    if (!this.canTransition(to)) throw new IllegalPluginStateTransitionError(this.#state, to)
    const from = this.#state
    this.#state = to
    this.#logger?.info(`dsh-link state: ${from} -> ${to}`)
    await this.#persistSnapshot()
    return this.#state
  }

  /** Mark a degradation reason. Never changes the state. */
  async degrade(reason: DegradationReason): Promise<void> {
    if (this.#degradation.has(reason)) return
    this.#degradation.add(reason)
    this.#logger?.warn(`dsh-link degraded: ${reason}`)
    await this.#persistSnapshot()
  }

  /** Clear one reason, or every reason when called without an argument. */
  async clearDegradation(reason?: DegradationReason): Promise<void> {
    if (reason === undefined) {
      if (this.#degradation.size === 0) return
      this.#degradation.clear()
    } else {
      if (!this.#degradation.delete(reason)) return
    }
    await this.#persistSnapshot()
  }

  /**
   * Flush the current in-memory state to `state.json` (other fields are preserved).
   *
   * Safe to call at any time; no caller needs it to observe a mutation, every
   * mutation persists eagerly.
   */
  async persist(): Promise<void> {
    await this.#persistSnapshot()
  }

  /**
   * The single persistence entry point: every mutation lands here.
   *
   * The snapshot is taken when the queued write *runs*, not when it is enqueued, and
   * writes are chained. Two overlapping mutations (say `transition()` and
   * `degrade()`) therefore serialize into "read the latest memory → merge → write"
   * instead of "read a half-applied file → overwrite". Memory stays authoritative:
   * a slow or failing write can never roll the machine back.
   */
  #persistSnapshot(): Promise<void> {
    const run = this.#persistQueue
      .then(() =>
        this.#store.updateState({
          state: this.#state,
          degradation: [...this.#degradation],
        }),
      )
      .then(() => undefined)
    // Keep the chain alive after a failed write; the caller still sees the rejection.
    this.#persistQueue = run.catch(() => undefined)
    return run
  }
}
