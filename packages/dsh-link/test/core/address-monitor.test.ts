import { describe, expect, it } from 'vitest'
import { AddressMonitor, ADDRESS_DEBOUNCE_CONFIRMATIONS } from '../../src/core/address-monitor.js'
import { PluginStateMachine } from '../../src/core/state-machine.js'
import { RegistrationError } from '../../src/ports/registration-client.js'
import {
  FakeClock,
  FakeDshAdapter,
  FakeLogger,
  FakeNetworkSource,
  FakeRegistrationClient,
  MemoryStateStore,
  globalAddress,
  temporaryAddress,
} from './fakes.js'

const A = '2a01:4f8:1::1'
const B = '2a01:4f8:1::2'

interface Harness {
  monitor: AddressMonitor
  clock: FakeClock
  network: FakeNetworkSource
  registration: FakeRegistrationClient
  dsh: FakeDshAdapter
  machine: PluginStateMachine
  trace: string[]
}

function build(options: { interface?: string } = {}): Harness {
  const clock = new FakeClock()
  const network = new FakeNetworkSource()
  const registration = new FakeRegistrationClient()
  const dsh = new FakeDshAdapter()
  const store = new MemoryStateStore()
  const machine = new PluginStateMachine({ store, initialState: 'ready' })
  const trace: string[] = []
  registration.trace = trace
  dsh.trace = trace

  const monitor = new AddressMonitor({
    network,
    registration,
    dsh,
    clock,
    logger: new FakeLogger(),
    port: 3080,
    ...(options.interface === undefined ? {} : { interface: options.interface }),
    hostId: () => 'host-1',
    stateMachine: machine,
  })

  return { monitor, clock, network, registration, dsh, machine, trace }
}

describe('AddressMonitor debounce (contract §5: 连续两次相同才处理)', () => {
  it('only applies a new address after two consecutive identical reads', async () => {
    const { monitor, network, dsh } = build()
    monitor.setAppliedAddress(A)

    network.addresses = [globalAddress(A)]
    expect((await monitor.pollOnce()).kind).toBe('unchanged')
    expect(dsh.applied).toHaveLength(0)

    // New address, first read: pending only.
    network.addresses = [globalAddress(B)]
    expect((await monitor.pollOnce()).kind).toBe('pending')
    expect(monitor.pendingAddress).toBe(B)
    expect(dsh.applied).toHaveLength(0)

    // Back to the applied address: the pending change is dropped.
    network.addresses = [globalAddress(A)]
    expect((await monitor.pollOnce()).kind).toBe('unchanged')
    expect(monitor.pendingAddress).toBeNull()
    expect(dsh.applied).toHaveLength(0)

    // Change again, read twice: applies exactly once.
    network.addresses = [globalAddress(B)]
    expect((await monitor.pollOnce()).kind).toBe('pending')
    expect((await monitor.pollOnce()).kind).toBe('applied')
    expect(dsh.applied).toHaveLength(1)
    expect(dsh.applied[0]?.host).toBe(B)
    expect(monitor.appliedAddress).toBe(B)

    // Re-reading the same address writes nothing again.
    expect((await monitor.pollOnce()).kind).toBe('unchanged')
    expect(dsh.applied).toHaveLength(1)
  })

  it('confirms after exactly ADDRESS_DEBOUNCE_CONFIRMATIONS reads', async () => {
    expect(ADDRESS_DEBOUNCE_CONFIRMATIONS).toBe(2)
    const { monitor, network, dsh } = build()
    monitor.setAppliedAddress(A)
    network.addresses = [globalAddress(B)]

    for (let i = 1; i < ADDRESS_DEBOUNCE_CONFIRMATIONS; i += 1) {
      expect((await monitor.pollOnce()).kind).toBe('pending')
    }
    expect((await monitor.pollOnce()).kind).toBe('applied')
    expect(dsh.applied).toHaveLength(1)
  })

  it('applies immediately on acquireNow (first bind has nothing to debounce)', async () => {
    const { monitor, network, dsh } = build()
    network.addresses = [globalAddress(A)]

    const outcome = await monitor.acquireNow()
    expect(outcome.kind).toBe('applied')
    expect(dsh.applied).toHaveLength(1)
    expect(dsh.applied[0]?.host).toBe(A)
  })
})

describe('AddressMonitor ordering (先 DNS 后改监听)', () => {
  it('reports the address to the service before touching the listener', async () => {
    const { monitor, network, dsh, trace } = build()
    monitor.setAppliedAddress(A)
    network.addresses = [globalAddress(B)]

    await monitor.pollOnce()
    await monitor.pollOnce()

    expect(trace).toEqual(['dns-update', 'apply-listener'])
    expect(dsh.applied).toHaveLength(1)
    expect(dsh.applied[0]).toMatchObject({ host: B, port: 3080 })
  })

  it('keeps the applied config and degrades dns_error when the report is rejected', async () => {
    const { monitor, network, dsh, machine, registration, trace } = build()
    monitor.setAppliedAddress(A)
    network.addresses = [globalAddress(B)]
    registration.addressError = new RegistrationError({ kind: 'http', status: 400 })

    await monitor.pollOnce()
    const outcome = await monitor.pollOnce()

    expect(outcome.kind).toBe('failed')
    expect(outcome.kind === 'failed' ? outcome.stage : null).toBe('dns')
    expect(dsh.applied).toHaveLength(0)
    expect(trace).toEqual(['dns-update'])
    expect(machine.isDegraded('dns_error')).toBe(true)
    expect(monitor.appliedAddress).toBe(A)
  })

  it('degrades server_unreachable on a transport failure and retries on the next poll', async () => {
    const { monitor, network, dsh, machine, registration } = build()
    monitor.setAppliedAddress(A)
    network.addresses = [globalAddress(B)]
    registration.addressError = new RegistrationError({ kind: 'network' })

    await monitor.pollOnce()
    expect((await monitor.pollOnce()).kind).toBe('failed')
    expect(machine.isDegraded('server_unreachable')).toBe(true)
    expect(dsh.applied).toHaveLength(0)

    // The pending address is kept, so a single further read retries the apply.
    registration.addressError = null
    const retried = await monitor.pollOnce()
    expect(retried.kind).toBe('applied')
    expect(dsh.applied).toHaveLength(1)
    expect(machine.isDegraded('server_unreachable')).toBe(false)
    expect(machine.isDegraded('dns_error')).toBe(false)
  })

  it('degrades config_error when the listener write is rejected (not a server outage)', async () => {
    const { monitor, network, dsh, machine } = build()
    monitor.setAppliedAddress(A)
    network.addresses = [globalAddress(B)]
    dsh.applyError = new Error('webserver block rejected')

    await monitor.pollOnce()
    const outcome = await monitor.pollOnce()
    expect(outcome).toMatchObject({ kind: 'failed', stage: 'listener' })
    expect(machine.isDegraded('config_error')).toBe(true)
    expect(machine.isDegraded('server_unreachable')).toBe(false)

    // Once the DSH config is fixed the retry applies and clears the mark.
    dsh.applyError = null
    const retried = await monitor.pollOnce()
    expect(retried.kind).toBe('applied')
    expect(machine.isDegraded('config_error')).toBe(false)
  })
})

describe('AddressMonitor without a usable address (契约: 保持原配置)', () => {
  it('never calls applyListenerConfig and degrades no_ipv6', async () => {
    const { monitor, network, dsh, machine } = build()
    monitor.setAppliedAddress(A)

    network.addresses = [
      temporaryAddress('2a01:4f8:9::9'),
      { ...globalAddress('fd00::1'), family: 'IPv6' },
      { ...globalAddress('127.0.0.1'), family: 'IPv4' },
    ]

    expect((await monitor.pollOnce()).kind).toBe('no_address')
    expect(dsh.applied).toHaveLength(0)
    expect(dsh.events).toEqual([])
    expect(machine.isDegraded('no_ipv6')).toBe(true)
    expect(monitor.appliedAddress).toBe(A)

    // A usable address clears the degradation once it is applied.
    network.addresses = [globalAddress(B)]
    await monitor.pollOnce()
    await monitor.pollOnce()
    expect(dsh.applied).toHaveLength(1)
    expect(machine.isDegraded('no_ipv6')).toBe(false)
  })

  it('reports an error and changes nothing when listing addresses throws', async () => {
    const { monitor, network, dsh, machine } = build()
    monitor.setAppliedAddress(A)
    network.error = new Error('boom')

    const outcome = await monitor.pollOnce()
    expect(outcome.kind).toBe('error')
    expect(dsh.events).toEqual([])
    expect(machine.degradation).toEqual([])
  })
})

describe('AddressMonitor selection', () => {
  it('passes the configured interface through to selectStableAddress', async () => {
    const { monitor, network, dsh } = build({ interface: 'en1' })
    network.addresses = [globalAddress('2a01:4f8:2::1', 'en0'), globalAddress('2a01:4f8:3::1', 'en1')]

    await monitor.acquireNow()
    expect(dsh.applied[0]?.host).toBe('2a01:4f8:3::1')
  })

  it('ignores temporary and deprecated addresses of the chosen interface', async () => {
    const { monitor, network, dsh } = build({ interface: 'en1' })
    network.addresses = [
      temporaryAddress('2a01:4f8:4::1', 'en1'),
      { ...globalAddress('2a01:4f8:4::2', 'en1'), deprecated: true },
      globalAddress('2a01:4f8:4::3', 'en1'),
    ]

    await monitor.acquireNow()
    expect(dsh.applied[0]?.host).toBe('2a01:4f8:4::3')
  })
})

describe('AddressMonitor.run', () => {
  it('polls on the configured interval until the signal aborts', async () => {
    const { monitor, clock, network } = build()
    monitor.setAppliedAddress(A)
    network.addresses = [globalAddress(A)]

    const controller = new AbortController()
    clock.stopAfter(controller, 3)
    await monitor.run(60, controller.signal)

    expect(clock.sleeps).toEqual([60_000, 60_000, 60_000])
    // The third sleep aborts the signal, so only two polls complete.
    expect(network.calls).toBe(2)
  })
})
