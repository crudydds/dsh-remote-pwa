import { describe, expect, it } from 'vitest'
import type { AcmeModule } from '../../src/core/acme.js'
import {
  ACME_ARI_SUPPORTED,
  HostCertificateManager,
  MILLIS_PER_DAY,
  RegistrationDnsChallengeWriter,
  createDnsChallengeWriter,
  shouldRenew,
} from '../../src/core/acme.js'
import { FakeClock, FakeLogger, FakeRegistrationClient, FIXED_START_MS, MemoryStateStore } from './fakes.js'

const CERT_PEM = '-----BEGIN CERTIFICATE-----\nfake-leaf\n-----END CERTIFICATE-----\n'
const KEY_PEM = '-----BEGIN PRIVATE KEY-----\nfake-leaf-key\n-----END PRIVATE KEY-----\n'
const NEW_CERT_PEM = '-----BEGIN CERTIFICATE-----\nfake-renewed\n-----END CERTIFICATE-----\n'
const ACCOUNT_KEY_PEM = '-----BEGIN EC PRIVATE KEY-----\nfake-account\n-----END EC PRIVATE KEY-----\n'
const HOST = { hostId: 'host-1', subdomain: 'abc234', fqdn: 'abc234.dsh.example.test' }

interface FakeAcme {
  module: AcmeModule
  calls: string[]
  autoCount: () => number
}

/**
 * Injected `acme-client` stand-in: records the flow and returns parsed date
 * sequences so the renewal decision can be exercised at its boundaries.
 */
function createFakeAcme(options: {
  notAfterSequence: Date[]
  autoError?: unknown
  chainCalls?: string[]
}): FakeAcme {
  const calls: string[] = []
  let readIndex = 0
  let autos = 0

  class FakeClient {
    autoCalls = 0
    async createAccount(): Promise<unknown> {
      calls.push('create-account')
      return {}
    }

    getAccountUrl(): string {
      return 'https://acme.test/acct/1'
    }

    async auto(auto: {
      challengeCreateFn: (...args: unknown[]) => Promise<unknown>
      challengeRemoveFn: (...args: unknown[]) => Promise<unknown>
    }): Promise<string> {
      this.autoCalls += 1
      autos += 1
      calls.push('auto')
      if (options.autoError !== undefined) {
        // Validation failures happen *after* the TXT record was published, which is
        // exactly the path where the orchestrator must still clean it up.
        await auto.challengeCreateFn({}, {}, 'txt-key-authorization')
        throw options.autoError
      }
      await auto.challengeCreateFn({}, {}, 'txt-key-authorization')
      await auto.challengeRemoveFn({}, {}, 'txt-key-authorization')
      return NEW_CERT_PEM
    }
  }

  const module = {
    Client: FakeClient,
    crypto: {
      async createPrivateEcdsaKey(curve: string): Promise<Buffer> {
        calls.push(`ecdsa:${curve}`)
        return Buffer.from(ACCOUNT_KEY_PEM)
      },
      async createCsr(data: { commonName: string; altNames?: string[] }): Promise<[Buffer, Buffer]> {
        calls.push(`csr:${data.commonName}`)
        return [Buffer.from(KEY_PEM), Buffer.from('CSR')]
      },
      readCertificateInfo(): {
        notBefore: Date
        notAfter: Date
        issuer: { commonName: string }
        domains: { commonName: string; altNames: string[] }
      } {
        const index = Math.min(readIndex, options.notAfterSequence.length - 1)
        readIndex += 1
        const notAfter = options.notAfterSequence[index] ?? new Date(FIXED_START_MS)
        return {
          notBefore: new Date(FIXED_START_MS),
          notAfter,
          issuer: { commonName: 'Fake CA' },
          domains: { commonName: HOST.fqdn, altNames: [HOST.fqdn] },
        }
      },
    },
    forge: {},
  } as unknown as AcmeModule

  return { module, calls, autoCount: () => autos }
}

interface Harness {
  manager: HostCertificateManager
  store: MemoryStateStore
  registration: FakeRegistrationClient
  clock: FakeClock
  calls: string[]
}

async function harness(options: {
  notAfterSequence: Date[]
  existing?: boolean
  autoError?: unknown
}): Promise<Harness> {
  const store = new MemoryStateStore()
  await store.updateState({ host: HOST, state: 'issuing_cert' })
  if (options.existing === true) {
    store.certificate = { certPem: CERT_PEM, keyPem: KEY_PEM }
  }

  const registration = new FakeRegistrationClient()
  const clock = new FakeClock()
  const acme = createFakeAcme({
    notAfterSequence: options.notAfterSequence,
    ...(options.autoError === undefined ? {} : { autoError: options.autoError }),
  })

  const manager = new HostCertificateManager({
    acme: acme.module,
    store,
    registration,
    clock,
    logger: new FakeLogger(),
    renewBeforeDays: 30,
  })

  return { manager, store, registration, clock, calls: acme.calls }
}

describe('shouldRenew (契约 §5: 证书 < 30 天到期才续期)', () => {
  it('renews strictly below the threshold and not at the exact boundary', () => {
    const now = FIXED_START_MS
    const atDays = (days: number): Date => new Date(now + days * MILLIS_PER_DAY)

    // Exactly 30 days left: still valid, do not renew yet.
    expect(shouldRenew(atDays(30), now, 30)).toBe(false)
    // One millisecond past the boundary: due.
    expect(shouldRenew(new Date(atDays(30).getTime() - 1), now, 30)).toBe(true)
    expect(shouldRenew(atDays(29), now, 30)).toBe(true)
    expect(shouldRenew(atDays(10), now, 30)).toBe(true)
    expect(shouldRenew(atDays(31), now, 30)).toBe(false)

    // The threshold comes from the plugin config, not a constant.
    expect(shouldRenew(atDays(8), now, 7)).toBe(false)
    expect(shouldRenew(atDays(6), now, 7)).toBe(true)

    // An unreadable expiry renews rather than trusting it.
    expect(shouldRenew('not-a-date', now, 30)).toBe(true)
    expect(shouldRenew(atDays(90).toISOString(), now, 30)).toBe(false)
  })

  it('documents that ARI is not available in the pinned acme-client', () => {
    expect(ACME_ARI_SUPPORTED).toBe(false)
  })
})

describe('HostCertificateManager', () => {
  it('keeps a certificate that is still valid and runs no ACME flow', async () => {
    const { manager, store, registration, calls } = await harness({
      existing: true,
      notAfterSequence: [new Date(FIXED_START_MS + 60 * MILLIS_PER_DAY)],
    })

    const outcome = await manager.ensureCertificateForHost()

    expect(outcome.renewed).toBe(false)
    expect(outcome.domain).toBe(HOST.fqdn)
    expect(outcome.material.notAfter.getTime()).toBe(FIXED_START_MS + 60 * MILLIS_PER_DAY)
    expect(calls).not.toContain('auto')
    expect(calls).not.toContain('ecdsa:P-256')
    expect(store.certificate).toEqual({ certPem: CERT_PEM, keyPem: KEY_PEM })
    expect(registration.certificateReports).toHaveLength(0)
  })

  it('issues, persists and reports a certificate when fewer than 30 days remain', async () => {
    const { manager, store, registration, calls } = await harness({
      existing: true,
      // First read: the stored (expiring) certificate; second: the fresh one.
      notAfterSequence: [
        new Date(FIXED_START_MS + 10 * MILLIS_PER_DAY),
        new Date(FIXED_START_MS + 90 * MILLIS_PER_DAY),
      ],
    })

    const outcome = await manager.ensureCertificateForHost()

    expect(outcome.renewed).toBe(true)
    expect(calls).toContain('ecdsa:P-256')
    expect(calls).toContain(`csr:${HOST.fqdn}`)
    expect(calls).toContain('auto')

    expect(store.certificate).toEqual({ certPem: NEW_CERT_PEM, keyPem: KEY_PEM })
    expect(store.state?.certificate).toEqual({
      notBefore: new Date(FIXED_START_MS).toISOString(),
      notAfter: new Date(FIXED_START_MS + 90 * MILLIS_PER_DAY).toISOString(),
    })
    expect(registration.certificateReports).toEqual([
      {
        notBefore: new Date(FIXED_START_MS).toISOString(),
        notAfter: new Date(FIXED_START_MS + 90 * MILLIS_PER_DAY).toISOString(),
      },
    ])
    // The ACME account URL is persisted for the next run.
    expect(store.state?.acmeAccountUrl).toBe('https://acme.test/acct/1')
  })

  it('generates the ECDSA P-256 account key once and reuses it afterwards', async () => {
    const first = await harness({
      notAfterSequence: [new Date(FIXED_START_MS + 90 * MILLIS_PER_DAY)],
    })
    await first.manager.ensureCertificateForHost()
    expect(first.calls.filter((call) => call === 'ecdsa:P-256')).toHaveLength(1)
    expect(first.store.accountKey).toContain('BEGIN EC PRIVATE KEY')

    // A second run with the stored key must not generate a new one.
    const second = await harness({
      existing: true,
      notAfterSequence: [new Date(FIXED_START_MS + 10 * MILLIS_PER_DAY), new Date(FIXED_START_MS + 90 * MILLIS_PER_DAY)],
    })
    second.store.accountKey = first.store.accountKey
    await second.manager.ensureCertificateForHost()
    expect(second.calls.filter((call) => call === 'ecdsa:P-256')).toHaveLength(0)
  })

  it('refuses to issue when the host is not bound', async () => {
    const store = new MemoryStateStore()
    const registration = new FakeRegistrationClient()
    const acme = createFakeAcme({ notAfterSequence: [new Date(FIXED_START_MS)] })
    const manager = new HostCertificateManager({
      acme: acme.module,
      store,
      registration,
      clock: new FakeClock(),
      logger: new FakeLogger(),
    })

    await expect(manager.ensureCertificateForHost()).rejects.toThrow(/not bound/)
  })

  it('cleans the TXT record up and writes no certificate when validation fails', async () => {
    const { manager, store, registration, calls } = await harness({
      notAfterSequence: [new Date(FIXED_START_MS)],
      autoError: new Error('dns-01 validation failed'),
    })

    await expect(manager.ensureCertificateForHost()).rejects.toThrow(/validation failed/)
    expect(calls).toContain('auto')
    expect(store.certificate).toBeNull()
    expect(registration.events).toContain('dns-cleanup')
    // The challenge was presented before the failure and removed afterwards.
    expect(registration.events.indexOf('dns-present')).toBeLessThan(
      registration.events.indexOf('dns-cleanup'),
    )
  })
})

describe('RegistrationDnsChallengeWriter', () => {
  it('bridges present/cleanup to the registration service and is idempotent', async () => {
    const registration = new FakeRegistrationClient()
    const writer = createDnsChallengeWriter({ registration, hostId: 'host-1' })

    await writer.present(['value-1'])
    expect(registration.acmeValueSets).toEqual([['value-1']])
    expect(registration.events).toEqual(['dns-present'])

    await writer.cleanup()
    await writer.cleanup()
    expect(registration.events).toEqual(['dns-present', 'dns-cleanup'])

    // cleanup() before present() is a no-op, not an error.
    const untouched = new FakeRegistrationClient()
    const idle = new RegistrationDnsChallengeWriter({ registration: untouched, hostId: 'host-1' })
    await idle.cleanup()
    expect(untouched.events).toEqual([])
  })
})
