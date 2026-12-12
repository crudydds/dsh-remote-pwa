import { describe, expect, it } from 'vitest'
import { canTransitionPluginState, PLUGIN_STATES, type PluginState } from '@dsh-link/shared'
import {
  IllegalPluginStateTransitionError,
  PluginStateMachine,
} from '../../src/core/state-machine.js'
import type {
  PersistedPluginState,
  PersistedPluginStatePatch,
} from '../../src/ports/state-store.js'
import { FakeLogger, MemoryStateStore } from './fakes.js'

function machineWith(store: MemoryStateStore, initialState?: PluginState): PluginStateMachine {
  return new PluginStateMachine({
    store,
    logger: new FakeLogger(),
    ...(initialState === undefined ? {} : { initialState }),
  })
}

/**
 * Store whose writes complete out of order, standing in for the real filesystem
 * latency that made two overlapping persist calls overwrite each other.
 */
class RacingStateStore extends MemoryStateStore {
  #delays: number[] = []
  readonly patches: PersistedPluginStatePatch[] = []

  delayNextWrite(ms: number): void {
    this.#delays.push(ms)
  }

  override async updateState(
    patch: PersistedPluginStatePatch,
  ): Promise<PersistedPluginState> {
    this.patches.push(patch)
    const delayMs = this.#delays.shift()
    if (delayMs !== undefined) {
      await new Promise<void>((resolve) => setTimeout(resolve, delayMs))
    }
    return super.updateState(patch)
  }
}

describe('PluginStateMachine', () => {
  it('walks the contract §5 happy path and persists every step', async () => {
    const store = new MemoryStateStore()
    const machine = machineWith(store)

    expect(machine.state).toBe('unbound')
    await machine.transition('awaiting_approval')
    await machine.transition('bound')
    await machine.transition('issuing_cert')
    await machine.transition('ready')

    expect(machine.state).toBe('ready')
    expect(store.state?.state).toBe('ready')
    expect(store.writes.length).toBe(4)
  })

  it('allows the documented fallbacks back to unbound', async () => {
    for (const from of ['awaiting_approval', 'bound', 'issuing_cert', 'ready'] as const) {
      const machine = machineWith(new MemoryStateStore(), from)
      await machine.transition('unbound')
      expect(machine.state).toBe('unbound')
    }
  })

  it('rejects every move that canTransitionPluginState rejects, and keeps the state', async () => {
    const legal = new Set<string>()
    const states: readonly PluginState[] = PLUGIN_STATES
    for (const from of states) {
      for (const to of states) {
        if (canTransitionPluginState(from, to)) legal.add(`${from}->${to}`)
      }
    }

    // Counterexamples from the shared table: these must all be refused.
    const counterexamples: Array<[PluginState, PluginState]> = [
      ['unbound', 'ready'],
      ['unbound', 'bound'],
      ['unbound', 'unbound'],
      ['awaiting_approval', 'ready'],
      ['awaiting_approval', 'issuing_cert'],
      ['bound', 'ready'],
      ['bound', 'awaiting_approval'],
      ['issuing_cert', 'awaiting_approval'],
      ['ready', 'bound'],
      ['ready', 'awaiting_approval'],
      ['ready', 'ready'],
    ]

    for (const [from, to] of counterexamples) {
      expect(legal.has(`${from}->${to}`), `${from}->${to} must not be legal`).toBe(false)

      const store = new MemoryStateStore()
      const machine = machineWith(store, from)
      await expect(machine.transition(to)).rejects.toBeInstanceOf(
        IllegalPluginStateTransitionError,
      )
      expect(machine.state).toBe(from)
      expect(store.state).toBeNull()
    }
  })

  it('marks degradation without moving the state, and clears it again', async () => {
    const store = new MemoryStateStore()
    const machine = machineWith(store, 'ready')

    await machine.degrade('no_ipv6')
    await machine.degrade('dns_error')
    expect(machine.state).toBe('ready')
    expect(machine.degradation).toEqual(['no_ipv6', 'dns_error'])
    expect(store.state?.degradation).toEqual(['no_ipv6', 'dns_error'])

    await machine.clearDegradation('no_ipv6')
    expect(machine.degradation).toEqual(['dns_error'])

    await machine.clearDegradation()
    expect(machine.degradation).toEqual([])
  })

  it('restores state, degradation and host identity written by another writer', async () => {
    const store = new MemoryStateStore()
    await store.updateState({
      state: 'ready',
      degradation: ['acme_error'],
      host: { hostId: 'host-1', subdomain: 'abc234', fqdn: 'abc234.dsh.example.test' },
    })

    const { machine, persisted } = await PluginStateMachine.load({ store })
    expect(machine.state).toBe('ready')
    expect(machine.degradation).toEqual(['acme_error'])
    expect(persisted?.host?.hostId).toBe('host-1')

    // A degraded `ready` may go back to issuing_cert (renewal) but not to `bound`.
    expect(machine.canTransition('issuing_cert')).toBe(true)
    expect(machine.canTransition('bound')).toBe(false)
  })

  it('persist() keeps the host identity and certificate written by the orchestrator', async () => {
    const store = new MemoryStateStore()
    await store.updateState({
      host: { hostId: 'host-1', subdomain: 'abc234', fqdn: 'abc234.dsh.example.test' },
      certificate: { notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2026-04-01T00:00:00.000Z' },
    })

    const machine = machineWith(store, 'bound')
    await machine.degrade('dns_error')

    expect(store.state?.host?.hostId).toBe('host-1')
    expect(store.state?.certificate?.notAfter).toBe('2026-04-01T00:00:00.000Z')
  })

  it('serializes concurrent transition + degrade so no mark is lost', async () => {
    const store = new RacingStateStore()
    // The transition write is slow, the degrade write is fast: without a single
    // serialized persist entry the late (stale) transition snapshot would overwrite
    // the degradation mark that landed in between.
    store.delayNextWrite(20)
    store.delayNextWrite(1)
    const machine = machineWith(store, 'bound')

    const transitioned = machine.transition('issuing_cert')
    const degraded = machine.degrade('dns_error')
    await Promise.all([transitioned, degraded])

    expect(machine.state).toBe('issuing_cert')
    expect(machine.degradation).toEqual(['dns_error'])
    expect(store.state?.state).toBe('issuing_cert')
    expect(store.state?.degradation).toEqual(['dns_error'])
    // The last write carries the complete in-memory snapshot (memory is the truth).
    expect(store.patches.at(-1)).toMatchObject({
      state: 'issuing_cert',
      degradation: ['dns_error'],
    })
  })

  it('keeps every mark when degradations are applied concurrently', async () => {
    const store = new RacingStateStore()
    store.delayNextWrite(20)
    store.delayNextWrite(1)
    store.delayNextWrite(1)
    const machine = machineWith(store, 'ready')

    await Promise.all([
      machine.degrade('no_ipv6'),
      machine.degrade('dns_error'),
      machine.degrade('acme_error'),
    ])

    const expected = ['acme_error', 'dns_error', 'no_ipv6']
    expect([...(store.state?.degradation ?? [])].sort()).toEqual(expected)
    expect([...machine.degradation].sort()).toEqual(expected)
  })
})
