import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import forge from 'node-forge'
import { afterEach, describe, expect, it } from 'vitest'
import type { CertMode, HostCodeTokenResponse, PluginConfig } from '@dsh-link/shared'
import { HostOrchestrator } from '../../src/core/orchestrator.js'
import { fingerprintOfPem, LocalCertificateManager, SAN_TYPE_IP } from '../../src/core/local-ca.js'
import { PluginStateMachine } from '../../src/core/state-machine.js'
import { FileStateStore } from '../../src/ports/state-store.js'
import { RegistrationError } from '../../src/ports/registration-client.js'
import { CERT_A_PEM } from './cert-fixtures.js'
import {
  FakeCertificateManager,
  FakeClock,
  FakeCodeDisplay,
  FakeDshAdapter,
  FakeLogger,
  FakeNetworkSource,
  FakeRegistrationClient,
  FIXED_START_MS,
  MemoryStateStore,
  globalAddress,
} from './fakes.js'

const ADDRESS = '2a01:4f8:1::1'
const NEXT_ADDRESS = '2a01:4f8:1::2'
const HOST = { hostId: 'host-1', subdomain: 'abc234', fqdn: 'abc234.dsh.example.test' }

const CONFIG: PluginConfig = {
  server: 'https://api.example.test',
  port: 3080,
  interface: 'auto',
  addressPollSec: 60,
  renewBeforeDays: 30,
  // The existing cases describe the ACME path; §15.4 keeps it available.
  certMode: 'acme',
}

interface Harness {
  orchestrator: HostOrchestrator
  store: MemoryStateStore
  registration: FakeRegistrationClient
  dsh: FakeDshAdapter
  network: FakeNetworkSource
  acme: FakeCertificateManager
  /** Present only in `certMode=local-ca` (§15.4). */
  localCa: FakeCertificateManager | undefined
  codeDisplay: FakeCodeDisplay
  clock: FakeClock
  logger: FakeLogger
}

interface HarnessOptions {
  addresses?: string[]
  listenerHost?: string
  registration?: FakeRegistrationClient
  stateMachineFactory?: (store: MemoryStateStore) => PluginStateMachine
  /** §15.4; defaults to `acme` so the existing cases keep their meaning. */
  certMode?: CertMode
  /** The CA certificate the fake local CA reports (`certMode=local-ca`). */
  caPem?: string
}

function harness(options: HarnessOptions = {}): Harness {
  const clock = new FakeClock()
  const store = new MemoryStateStore()
  const registration = options.registration ?? new FakeRegistrationClient()
  const dsh = new FakeDshAdapter({
    host: options.listenerHost ?? '127.0.0.1',
    port: 3080,
    publicUrl: 'http://127.0.0.1:3080/',
    trustedHosts: ['localhost'],
  })
  const network = new FakeNetworkSource()
  network.addresses = (options.addresses ?? [ADDRESS]).map((address) => globalAddress(address))
  const acme = new FakeCertificateManager()
  const certMode = options.certMode ?? 'acme'
  // Only `local-ca` gets a local manager: in `acme` mode the orchestrator must have
  // no local CA to fall back to, so a regression that picks the wrong branch fails.
  const localCa = certMode === 'local-ca' ? new FakeCertificateManager() : undefined
  if (localCa !== undefined) localCa.caPem = options.caPem
  const codeDisplay = new FakeCodeDisplay()
  const logger = new FakeLogger()

  const orchestrator = new HostOrchestrator({
    config: { ...CONFIG, certMode },
    store,
    registration,
    dsh,
    network,
    acme,
    ...(localCa === undefined ? {} : { localCa }),
    codeDisplay,
    clock,
    logger,
    version: '0.1.0',
    hostName: 'test-host',
    ...(options.stateMachineFactory === undefined
      ? {}
      : { stateMachine: options.stateMachineFactory(store) }),
  })

  return { orchestrator, store, registration, dsh, network, acme, localCa, codeDisplay, clock, logger }
}

/** Seed a previously bound, ready host (as a restart would find it). */
async function seedReady(harnessState: Harness, state: 'bound' | 'ready' = 'ready'): Promise<void> {
  harnessState.store.hostToken = 'device-token'
  await harnessState.store.updateState({
    state,
    host: HOST,
    certificate: {
      notBefore: new Date(FIXED_START_MS).toISOString(),
      notAfter: new Date(FIXED_START_MS + 90 * 86_400_000).toISOString(),
    },
  })
}

/** Fake registration client that runs a hook between two host-code polls. */
class HookableRegistrationClient extends FakeRegistrationClient {
  onPoll?: () => Promise<void>

  override async pollHostCodeToken(
    codeId: string,
    hostSecret: string,
  ): Promise<HostCodeTokenResponse> {
    const response = await super.pollHostCodeToken(codeId, hostSecret)
    const hook = this.onPoll
    this.onPoll = undefined
    if (hook !== undefined) await hook()
    return response
  }
}

describe('HostOrchestrator.bind (契约 §5 绑定流程)', () => {
  it('drives unbound → awaiting_approval → bound → issuing_cert → ready', async () => {
    const h = harness()
    const trace: string[] = []
    h.registration.trace = trace
    h.dsh.trace = trace

    const status = await h.orchestrator.bind()

    expect(status.state).toBe('ready')
    expect(status.bound).toBe(true)
    expect(status.host?.fqdn).toBe(HOST.fqdn)
    expect(h.store.hostToken).toBe('device-token')

    // The host code was displayed and then cleared once claimed.
    expect(h.codeDisplay.shown).toHaveLength(1)
    expect(h.codeDisplay.shown[0]?.hostCode).toBe('ABCDEFGH')
    expect(h.codeDisplay.shown[0]?.qrPayload).toContain('code=ABCDEFGH')
    expect(h.codeDisplay.clears).toBe(1)

    // The listener got the address, the certificate paths and the fqdn.
    expect(h.dsh.applied).toHaveLength(1)
    const applied = h.dsh.applied[0]!
    expect(applied.host).toBe(ADDRESS)
    expect(applied.port).toBe(3080)
    expect(applied.certFile).toBe(h.store.paths.certFile)
    expect(applied.keyFile).toBe(h.store.paths.keyFile)
    expect(applied.publicUrl).toBe('https://[2a01:4f8:1::1]:3080/')
    expect(applied.trustedHosts).toContain(HOST.fqdn)
    expect(applied.trustedHosts).toContain('localhost')

    // DNS was written before the listener moved, and the listener moved exactly once
    // (address + certificate written in a single config reload).
    expect(trace).toEqual(['dns-update', 'apply-listener'])
    expect(status.publicUrl).toBe('https://[2a01:4f8:1::1]:3080/')
    expect(status.certificate?.notAfter).toBeDefined()
  })

  it('settles in bound with no_ipv6 and never touches the listener when there is no IPv6', async () => {
    const h = harness({ addresses: [] })

    const status = await h.orchestrator.bind()

    expect(status.state).toBe('bound')
    expect(status.degradation).toContain('no_ipv6')
    expect(h.dsh.applied).toHaveLength(0)
    expect(h.dsh.events).not.toContain('apply-listener')
    expect(h.acme.calls).toBe(0)
    expect(h.registration.events).not.toContain('dns-update')
  })

  it('returns to unbound and rethrows when the host code is never claimed', async () => {
    const h = harness()
    h.registration.polls = [{ status: 'pending' }]
    // Expire the code before the second poll.
    h.registration.hostCode = {
      ...h.registration.hostCode,
      expiresAt: new Date(FIXED_START_MS + 3_500).toISOString(),
    }

    await expect(h.orchestrator.bind()).rejects.toMatchObject({ kind: 'expired' })
    expect(h.orchestrator.state).toBe('unbound')
    expect(h.store.hostToken).toBeNull()
    expect(h.codeDisplay.clears).toBe(1)
  })

  it('aborts the poll on unbind and never force-unbinds the state the user moved to', async () => {
    let machine: PluginStateMachine | null = null
    const registration = new HookableRegistrationClient()
    registration.polls = [{ status: 'pending' }]
    const h = harness({
      registration,
      stateMachineFactory: (store) => {
        const created = new PluginStateMachine({ store })
        machine = created
        return created
      },
    })

    registration.onPoll = async () => {
      // The user unbinds while the phone has not approved yet…
      await h.orchestrator.unbind()
      // …and starts a new binding immediately: that newer state must survive.
      await machine!.transition('awaiting_approval')
      await machine!.transition('bound')
    }

    const status = await h.orchestrator.bind()

    // The cancelled poll returns silently instead of falling into the "expired" path,
    // which would force `unbound` and mark `revoked` over the new state.
    expect(status.state).toBe('bound')
    expect(status.degradation).not.toContain('revoked')
    expect(h.store.state?.state).toBe('bound')
    expect(h.store.hostToken).toBeNull()
  })
})

describe('HostOrchestrator.restore (启动恢复)', () => {
  it('stays unbound without a token', async () => {
    const h = harness()
    const status = await h.orchestrator.restore()

    expect(status.state).toBe('unbound')
    expect(status.bound).toBe(false)
  })

  it('drops a rejected token, degrades revoked and returns to unbound', async () => {
    const h = harness()
    await seedReady(h)
    h.registration.statusError = new RegistrationError({ kind: 'unauthorized', status: 401 })

    const status = await h.orchestrator.restore()

    expect(status.state).toBe('unbound')
    expect(status.degradation).toContain('revoked')
    expect(h.store.hostToken).toBeNull()
    expect(h.store.state?.host).toBeNull()

    // Re-binding clears the stale `revoked` mark once the new host token is issued.
    h.registration.statusError = null
    const rebound = await h.orchestrator.bind()
    expect(rebound.bound).toBe(true)
    expect(rebound.degradation).not.toContain('revoked')
  })

  it('keeps the binding when the service is unreachable (an outage is not an unbind)', async () => {
    const h = harness()
    await seedReady(h)
    h.registration.statusError = new RegistrationError({ kind: 'network' })

    const status = await h.orchestrator.restore()

    expect(status.bound).toBe(true)
    expect(status.state).toBe('ready')
    expect(status.degradation).toContain('server_unreachable')
    expect(h.store.hostToken).toBe('device-token')
  })

  it('re-applies the listener rows for a persisted ready state', async () => {
    const h = harness({ listenerHost: ADDRESS })
    await seedReady(h)

    const status = await h.orchestrator.restore()

    expect(status.state).toBe('ready')
    expect(h.dsh.applied).toHaveLength(1)
    expect(h.dsh.applied[0]?.host).toBe(ADDRESS)
    expect(h.dsh.applied[0]?.certFile).toBe(h.store.paths.certFile)
    expect(h.registration.events).toContain('bindings')
  })
})

describe('HostOrchestrator unbind / revoke', () => {
  it('unbind clears the token and returns to unbound', async () => {
    const h = harness()
    await seedReady(h)
    await h.orchestrator.restore()

    const status = await h.orchestrator.unbind()

    expect(status.state).toBe('unbound')
    expect(status.bound).toBe(false)
    expect(h.store.hostToken).toBeNull()
    expect(h.store.state?.host).toBeNull()
  })

  it('revokeAllDevices revokes the DSH sessions, unbinds and marks revoked', async () => {
    const h = harness()
    await seedReady(h)
    await h.orchestrator.restore()

    const status = await h.orchestrator.revokeAllDevices()

    expect(h.dsh.revocations).toHaveLength(1)
    expect(status.state).toBe('unbound')
    expect(status.degradation).toContain('revoked')
  })
})

describe('HostOrchestrator runtime behaviour', () => {
  it('applies a changed address after the debounce and refreshes publicUrl', async () => {
    const h = harness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h)
    await h.orchestrator.restore()
    const before = h.dsh.applied.length

    h.network.addresses = [globalAddress(NEXT_ADDRESS)]
    expect((await h.orchestrator.tickAddress()).kind).toBe('pending')
    expect(h.dsh.applied).toHaveLength(before)

    expect((await h.orchestrator.tickAddress()).kind).toBe('applied')
    expect(h.dsh.applied).toHaveLength(before + 1)
    const applied = h.dsh.applied.at(-1)!
    expect(applied.host).toBe(NEXT_ADDRESS)
    expect(applied.publicUrl).toBe('https://[2a01:4f8:1::2]:3080/')
    // The certificate paths and trusted hosts survive an address change.
    expect(applied.certFile).toBe(h.store.paths.certFile)
    expect(applied.trustedHosts).toContain(HOST.fqdn)
  })

  it('a failing heartbeat never unbinds or rewrites the listener', async () => {
    const h = harness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h)
    await h.orchestrator.restore()
    const applied = h.dsh.applied.length
    h.registration.statusError = new RegistrationError({ kind: 'network' })

    expect(await h.orchestrator.beat()).toBe(false)
    expect(await h.orchestrator.beat()).toBe(false)

    expect(h.orchestrator.state).toBe('ready')
    expect(h.store.hostToken).toBe('device-token')
    expect(h.dsh.applied).toHaveLength(applied)
  })

  it('renews and reloads the webserver row only when the certificate is due', async () => {
    const h = harness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h)
    await h.orchestrator.restore()

    // Not due: the certificate manager reports no renewal, nothing is applied.
    h.acme.renewed = false
    const applied = h.dsh.applied.length
    expect(await h.orchestrator.checkCertificate()).toEqual({ renewed: false, ok: true })
    expect(h.dsh.applied).toHaveLength(applied)

    // Due: the new certificate triggers one listener reload.
    h.acme.renewed = true
    expect(await h.orchestrator.checkCertificate()).toEqual({ renewed: true, ok: true })
    expect(h.dsh.applied).toHaveLength(applied + 1)
    expect(h.acme.calls).toBe(2)
  })

  it('degrades acme_error and stays put when issuance fails', async () => {
    const h = harness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h)
    await h.orchestrator.restore()
    h.acme.error = new Error('acme down')

    expect(await h.orchestrator.checkCertificate()).toEqual({ renewed: false, ok: false })
    expect(h.orchestrator.state).toBe('ready')
    expect(h.orchestrator.status().degradation).toContain('acme_error')
    expect(h.orchestrator.status().lastError).toContain('acme down')
  })

  it('renews a bound host through issuing_cert so the state matches the listener', async () => {
    const h = harness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h, 'bound')
    await h.orchestrator.restore()
    expect(h.orchestrator.state).toBe('bound')
    expect(h.dsh.applied).toHaveLength(0)

    expect(await h.orchestrator.checkCertificate()).toEqual({ renewed: true, ok: true })

    // The certificate path is the issuing path: bound → issuing_cert → ready, with the
    // listener reloaded in the same move. Leaving the state at `bound` would claim
    // something that is not true.
    expect(h.orchestrator.state).toBe('ready')
    expect(h.store.state?.state).toBe('ready')
    expect(h.dsh.applied).toHaveLength(1)
    expect(h.dsh.applied[0]?.certFile).toBe(h.store.paths.certFile)
  })

  it('degrades config_error (not server_unreachable) when the listener write is rejected', async () => {
    const h = harness()
    h.dsh.applyError = new Error('invalid webserver block')

    const status = await h.orchestrator.bind()

    expect(status.state).toBe('issuing_cert')
    expect(status.degradation).toContain('config_error')
    expect(status.degradation).not.toContain('server_unreachable')
    expect(h.store.state?.degradation).toContain('config_error')

    // The DSH config is fixed: the retry applies the rows and clears the mark.
    h.dsh.applyError = null
    expect(await h.orchestrator.checkCertificate()).toEqual({ renewed: true, ok: true })
    expect(h.orchestrator.state).toBe('ready')
    expect(h.orchestrator.status().degradation).not.toContain('config_error')
  })

  it('runs every background loop until the signal aborts', async () => {
    const h = harness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h)
    await h.orchestrator.restore()

    const controller = new AbortController()
    h.clock.stopAfter(controller, 4)
    await h.orchestrator.run(controller.signal)

    expect(h.clock.sleeps.length).toBeGreaterThanOrEqual(4)
    expect(h.registration.events.filter((event) => event === 'status').length).toBeGreaterThan(0)
  })

  it('exposes the server-side probe result for the card', async () => {
    const h = harness()
    await expect(h.orchestrator.probe()).rejects.toThrow(/not bound/)

    await seedReady(h)
    await h.orchestrator.restore()
    const result = await h.orchestrator.probe()
    expect(result.status).toBe('reachable')
  })
})

/**
 * `certMode=local-ca` (docs/CONTRACTS.md §15.4) — the default since the IPv6
 * direct-connect decision. The ACME path must stay completely untouched: no
 * account, no DNS-01 challenge, no challenge cleanup.
 */
describe('HostOrchestrator certMode=local-ca (§15.4)', () => {
  it('issues with the local CA, never touches ACME, and serves https://[ipv6]:port/', async () => {
    const h = harness({ certMode: 'local-ca', caPem: CERT_A_PEM })
    const status = await h.orchestrator.bind()

    expect(status.state).toBe('ready')
    expect(h.localCa?.calls).toBe(1)
    // No ACME account, no DNS-01 challenge and no cleanup: the consumer of
    // `setAcmeChallenge`/`clearAcmeChallenge` is never reached in this mode.
    expect(h.acme.calls).toBe(0)
    expect(h.registration.events).not.toContain('dns-present')
    expect(h.registration.events).not.toContain('dns-cleanup')
    expect(h.registration.acmeValueSets).toHaveLength(0)

    // The address is still reported to the service — that is registration, not DNS.
    expect(h.registration.events).toContain('dns-update')

    // §15.4: the listener binds the IPv6 literal, so the bracket form is authoritative.
    expect(status.publicUrl).toBe('https://[2a01:4f8:1::1]:3080/')
    expect(h.dsh.applied).toHaveLength(1)
    expect(h.dsh.applied[0]?.host).toBe(ADDRESS)
    expect(h.dsh.applied[0]?.publicUrl).toBe('https://[2a01:4f8:1::1]:3080/')

    // The card gets the CA fingerprint (the one the phone has to trust) and the URL
    // the phone downloads `ca.pem` from (§15.3).
    expect(status.caFingerprint).toBe(fingerprintOfPem(CERT_A_PEM))
    expect(status.caDownloadUrl).toBe(
      `https://api.example.test/v1/hosts/${encodeURIComponent(status.host?.hostId ?? '')}/ca.pem`,
    )
  })

  it('re-issues the leaf on an address change and writes the listener row exactly once', async () => {
    const h = harness({ certMode: 'local-ca', addresses: [ADDRESS], listenerHost: ADDRESS })
    await seedReady(h)
    await h.orchestrator.restore()
    const applied = h.dsh.applied.length
    const reissues = h.localCa!.calls

    h.network.addresses = [globalAddress(NEXT_ADDRESS)]
    expect((await h.orchestrator.tickAddress()).kind).toBe('pending')
    // The one-shot builder re-issues the leaf only when the address is confirmed.
    expect(h.localCa!.calls).toBe(reissues)
    expect((await h.orchestrator.tickAddress()).kind).toBe('applied')

    expect(h.localCa!.calls).toBe(reissues + 1)
    expect(h.dsh.applied).toHaveLength(applied + 1)
    expect(h.dsh.events.filter((event) => event === 'apply-listener')).toHaveLength(applied + 1)
    expect(h.dsh.applied.at(-1)?.host).toBe(NEXT_ADDRESS)
    expect(h.dsh.applied.at(-1)?.publicUrl).toBe('https://[2a01:4f8:1::2]:3080/')
  })

  it('degrades ca_error (not acme_error) when the local CA cannot be read or created', async () => {
    const h = harness({ certMode: 'local-ca' })
    h.localCa!.error = new Error('ca-key.pem is unreadable')

    const status = await h.orchestrator.bind()

    expect(status.degradation).toContain('ca_error')
    expect(status.degradation).not.toContain('acme_error')
    expect(status.lastError).toContain('ca-key.pem')
    // The certificate is issued before the listener moves, so nothing was written.
    expect(h.dsh.applied).toHaveLength(0)
    // The mark is persistable, i.e. `ca_error` is in the shared enum.
    expect(h.store.state?.degradation).toContain('ca_error')
  })

  it('keeps acme_error for the ACME path', async () => {
    const h = harness()
    h.acme.error = new Error('acme down')

    const status = await h.orchestrator.bind()

    expect(status.degradation).toContain('acme_error')
    expect(status.degradation).not.toContain('ca_error')
    expect(status.caFingerprint).toBeNull()
    expect(status.caDownloadUrl).toBeNull()
  })
})

/* ------------------------------------------------------------------ *
 * §15.4: the leaf's IP SAN must follow the applied address.
 *
 * These cases run the **real** local CA over a `FileStateStore` in a temp
 * directory, so the assertion is on the actual `cert.pem` bytes the webserver
 * serves — not on a value the fake manager was told to return. Reading it back
 * with `forge` is exactly what a TLS client (the phone) does.
 * ------------------------------------------------------------------ */

interface LocalCaDiskHarness {
  orchestrator: HostOrchestrator
  store: FileStateStore
  registration: FakeRegistrationClient
  dsh: FakeDshAdapter
  network: FakeNetworkSource
  localCa: LocalCertificateManager
  clock: FakeClock
  logger: FakeLogger
}

/**
 * A `certMode=local-ca` harness whose state store is a real directory, so
 * `cert.pem` exists on disk and can be parsed after every reissue.
 */
async function localCaDiskHarness(
  options: { addresses?: string[]; listenerHost?: string } = {},
): Promise<{ h: LocalCaDiskHarness; dir: string }> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-link-orchestrator-'))
  const clock = new FakeClock()
  const store = new FileStateStore(dir)
  await store.ensureRoot()
  const registration = new FakeRegistrationClient()
  const dsh = new FakeDshAdapter({
    host: options.listenerHost ?? '127.0.0.1',
    port: 3080,
    publicUrl: 'http://127.0.0.1:3080/',
    trustedHosts: ['localhost'],
  })
  const network = new FakeNetworkSource()
  network.addresses = (options.addresses ?? [ADDRESS]).map((address) => globalAddress(address))
  const logger = new FakeLogger()
  const localCa = new LocalCertificateManager({
    store,
    registration,
    logger,
    now: () => clock.now(),
  })
  const orchestrator = new HostOrchestrator({
    config: { ...CONFIG, certMode: 'local-ca' },
    store,
    registration,
    dsh,
    network,
    acme: new FakeCertificateManager(),
    localCa,
    codeDisplay: new FakeCodeDisplay(),
    clock,
    logger,
    version: '0.1.0',
    hostName: 'test-host',
  })
  return { h: { orchestrator, store, registration, dsh, network, localCa, clock, logger }, dir }
}

/** Read `cert.pem` back the way a TLS client does and return its IP SANs (type 7). */
async function certFileIpSans(dir: string): Promise<string[]> {
  const certificate = forge.pki.certificateFromPem(await readFile(join(dir, 'cert.pem'), 'utf8'))
  const extension = certificate.getExtension('subjectAltName') as {
    altNames: Array<{ type: number; ip?: string }>
  }
  return extension.altNames
    .filter((altName) => altName.type === SAN_TYPE_IP && altName.ip !== undefined)
    .map((altName) => altName.ip as string)
}

describe('HostOrchestrator certMode=local-ca: address change re-signs the leaf (§15.4)', () => {
  const dirs: string[] = []
  afterEach(async () => {
    await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
  })

  it('writes the NEW address into cert.pem and the listener row, in one listener write', async () => {
    const created = await localCaDiskHarness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    dirs.push(created.dir)
    const { h, dir } = created

    // First issuance at bind time: the leaf covers the applied address.
    expect((await h.orchestrator.bind()).state).toBe('ready')
    expect(await certFileIpSans(dir)).toContain(ADDRESS)

    const appliesBefore = h.dsh.events.filter((event) => event === 'apply-listener').length

    h.network.addresses = [globalAddress(NEXT_ADDRESS)]
    expect((await h.orchestrator.tickAddress()).kind).toBe('pending')
    expect((await h.orchestrator.tickAddress()).kind).toBe('applied')

    // The regression: `#ensureCertificate()` used to reset `setAppliedIpv6()` to
    // `monitor.appliedAddress`, which is still the OLD address while the listener
    // row is being built, so the leaf kept the stale IP SAN.
    const ips = await certFileIpSans(dir)
    expect(ips).toContain(NEXT_ADDRESS)
    expect(ips).not.toContain(ADDRESS)

    // The listener row points at the new address and was written exactly once.
    expect(h.dsh.applied.at(-1)?.host).toBe(NEXT_ADDRESS)
    expect(h.dsh.events.filter((event) => event === 'apply-listener')).toHaveLength(
      appliesBefore + 1,
    )
  })

  it('keeps the no-argument first issuance on monitor.appliedAddress', async () => {
    const created = await localCaDiskHarness({ addresses: [ADDRESS], listenerHost: ADDRESS })
    dirs.push(created.dir)
    const { h, dir } = created

    // `bind()` issues through `#ensureCertificate()` with no explicit address: the
    // fallback must stay `monitor.appliedAddress`, never `null` (which would sign
    // the leaf for the loopback address only).
    expect((await h.orchestrator.bind()).state).toBe('ready')

    expect(await certFileIpSans(dir)).toContain(ADDRESS)
    expect(h.dsh.applied[0]?.host).toBe(ADDRESS)
  })
})
