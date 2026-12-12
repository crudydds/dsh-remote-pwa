import { webcrypto } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import type { PluginConfig } from '@dsh-link/shared'
import { BootstrapReporter, encryptTokenForDevice } from '../../src/core/bootstrap.js'
import { HostOrchestrator } from '../../src/core/orchestrator.js'
import {
  FakeCertificateManager,
  FakeClock,
  FakeCodeDisplay,
  FakeDshAdapter,
  FakeLogger,
  FakeNetworkSource,
  FakeRegistrationClient,
  MemoryStateStore,
  globalAddress,
} from './fakes.js'

/**
 * §16.3 encrypted relay: the Node ciphertext must decrypt with WebCrypto exactly as
 * the phone does (§16.4), an empty key list is a silent skip, and a failure never
 * disturbs the existing certificate/address/registration flow.
 */

const TOKEN = 'A'.repeat(43)
const DEVICE_ID = '9f1c1f2e-6f3a-4b6d-9a55-2f5c8e1d7a10'
const HOST = { hostId: 'host-1', subdomain: 'abc234', fqdn: 'abc234.dsh.example.test' }
const CONFIG: PluginConfig = {
  server: 'https://api.example.test',
  port: 3080,
  interface: 'auto',
  addressPollSec: 60,
  renewBeforeDays: 30,
  certMode: 'acme',
}

/** The WebCrypto key type as `node:crypto` names it (no DOM lib in this package). */
type WebCryptoKey = Parameters<typeof webcrypto.subtle.decrypt>[1]

interface PhoneKey {
  readonly spkiB64url: string
  readonly privateKey: WebCryptoKey
}

/** Generate the exact phone key pair of §16.4 and export its SPKI as base64url. */
async function generatePhoneKey(): Promise<PhoneKey> {
  const pair = (await webcrypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  )) as unknown as { publicKey: WebCryptoKey; privateKey: WebCryptoKey }
  const spki = await webcrypto.subtle.exportKey('spki', pair.publicKey)
  return {
    spkiB64url: Buffer.from(spki).toString('base64url'),
    privateKey: pair.privateKey,
  }
}

/** The phone side of §16.4: RSA-OAEP + SHA-256, then UTF-8 text. */
async function decryptAsPhone(ciphertextB64url: string, privateKey: WebCryptoKey): Promise<string> {
  const plain = await webcrypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    privateKey,
    Buffer.from(ciphertextB64url, 'base64url'),
  )
  return new TextDecoder().decode(plain)
}

async function report(reporter: BootstrapReporter): Promise<unknown> {
  return reporter.report('host-1', TOKEN)
}

function recorder(): FakeRegistrationClient {
  return new FakeRegistrationClient()
}

describe('RSA-OAEP compatibility with the phone (§16.3/§16.4)', () => {
  it('decrypts the Node ciphertext with crypto.subtle and recovers the token', async () => {
    const phone = await generatePhoneKey()
    const ciphertext = encryptTokenForDevice(TOKEN, phone.spkiB64url)

    // RSA-OAEP-256 ciphertext for a 2048-bit key is exactly one 256-byte block.
    expect(Buffer.from(ciphertext, 'base64url').byteLength).toBe(256)
    await expect(decryptAsPhone(ciphertext, phone.privateKey)).resolves.toBe(TOKEN)
  })

  it('encrypts one ciphertext per phone and uploads only ciphertext', async () => {
    const first = await generatePhoneKey()
    const second = await generatePhoneKey()
    const registration = recorder()
    registration.bootstrapDeviceKeys = [
      { deviceId: DEVICE_ID, publicKeySpkiB64url: first.spkiB64url },
      { deviceId: 'b7c1f8a0-1d2e-4c3b-8f4a-5d6e7c8b9a01', publicKeySpkiB64url: second.spkiB64url },
    ]
    const logger = new FakeLogger()
    const reporter = new BootstrapReporter({ registration, logger })

    await expect(reporter.report('host-1', TOKEN)).resolves.toBe('reported')
    expect(registration.bootstrapPuts).toHaveLength(1)
    const batch = registration.bootstrapPuts[0]!
    expect(batch.hostId).toBe('host-1')
    expect(batch.items).toHaveLength(2)
    await expect(decryptAsPhone(batch.items[0]!.ciphertextB64url, first.privateKey)).resolves.toBe(TOKEN)
    await expect(decryptAsPhone(batch.items[1]!.ciphertextB64url, second.privateKey)).resolves.toBe(TOKEN)
    // Only the count is logged; never the token, the keys or the ciphertext.
    for (const entry of logger.entries) expect(entry.message).not.toContain(TOKEN)
  })
})

describe('no bound devices is a silent skip (§16.3)', () => {
  it('does not PUT, does not warn and logs one debug line', async () => {
    const registration = recorder()
    registration.bootstrapDeviceKeys = []
    const logger = new FakeLogger()
    const reporter = new BootstrapReporter({ registration, logger })

    await expect(report(reporter)).resolves.toBe('skipped')
    expect(registration.bootstrapPuts).toHaveLength(0)
    expect(logger.messages('warn')).toHaveLength(0)
    expect(logger.messages('error')).toHaveLength(0)
    expect(logger.messages('debug').join('\n')).toContain('skipping the launch-token relay')
  })
})

describe('relay failures stay contained (§16.3)', () => {
  it('reports the failure once at info level and never throws', async () => {
    const registration = recorder()
    registration.bootstrapKeysError = new Error('registration service down')
    const logger = new FakeLogger()
    const reporter = new BootstrapReporter({ registration, logger })

    await expect(report(reporter)).resolves.toBe('failed')
    expect(registration.bootstrapPuts).toHaveLength(0)
    expect(logger.messages('info').join('\n')).toContain('will be retried')
    expect(logger.messages('warn')).toHaveLength(0)
  })
})

describe('one broken public key must not break the other phones (§16.3)', () => {
  it('skips the failing device and still relays to the remaining ones', async () => {
    const first = await generatePhoneKey()
    const third = await generatePhoneKey()
    const registration = recorder()
    registration.bootstrapDeviceKeys = [
      { deviceId: DEVICE_ID, publicKeySpkiB64url: first.spkiB64url },
      { deviceId: 'b7c1f8a0-1d2e-4c3b-8f4a-5d6e7c8b9a01', publicKeySpkiB64url: 'not-a-key' },
      { deviceId: 'c8d2e9b1-2e3f-4d40-9f50-6e7f8d9c0b12', publicKeySpkiB64url: third.spkiB64url },
    ]
    const logger = new FakeLogger()
    const reporter = new BootstrapReporter({ registration, logger })

    await expect(reporter.report('host-1', TOKEN)).resolves.toBe('reported')

    expect(registration.bootstrapPuts).toHaveLength(1)
    const items = registration.bootstrapPuts[0]!.items
    expect(items).toHaveLength(2)
    expect(items.map((item) => item.deviceId)).toEqual([DEVICE_ID, 'c8d2e9b1-2e3f-4d40-9f50-6e7f8d9c0b12'])
    // The two good phones can still decrypt the token.
    await expect(decryptAsPhone(items[0]!.ciphertextB64url, first.privateKey)).resolves.toBe(TOKEN)
    await expect(decryptAsPhone(items[1]!.ciphertextB64url, third.privateKey)).resolves.toBe(TOKEN)

    // Only the counts are logged — never the token, the keys or the ciphertext.
    const info = logger.messages('info').join('\n')
    expect(info).toContain('skipped 1 device(s)')
    expect(info).not.toContain(TOKEN)
    expect(info).not.toContain('not-a-key')
    expect(logger.messages('warn')).toHaveLength(0)
    expect(logger.messages('error')).toHaveLength(0)
  })

  it('fails only when every device is broken', async () => {
    const registration = recorder()
    registration.bootstrapDeviceKeys = [
      { deviceId: DEVICE_ID, publicKeySpkiB64url: 'not-a-key' },
      { deviceId: 'b7c1f8a0-1d2e-4c3b-8f4a-5d6e7c8b9a01', publicKeySpkiB64url: 'also-not-a-key' },
      { deviceId: 'c8d2e9b1-2e3f-4d40-9f50-6e7f8d9c0b12', publicKeySpkiB64url: 'still-not-a-key' },
    ]
    const logger = new FakeLogger()
    const reporter = new BootstrapReporter({ registration, logger })

    await expect(reporter.report('host-1', TOKEN)).resolves.toBe('failed')
    expect(registration.bootstrapPuts).toHaveLength(0)
    const info = logger.messages('info').join('\n')
    expect(info).toContain('skipped 3 device(s)')
    expect(info).not.toContain(TOKEN)
    expect(logger.messages('warn')).toHaveLength(0)
  })

  it('keeps the relay alive when one device throws in an injected encryptor', async () => {
    const registration = recorder()
    registration.bootstrapDeviceKeys = [
      { deviceId: DEVICE_ID, publicKeySpkiB64url: 'key-a' },
      { deviceId: 'b7c1f8a0-1d2e-4c3b-8f4a-5d6e7c8b9a01', publicKeySpkiB64url: 'key-b' },
    ]
    const logger = new FakeLogger()
    const reporter = new BootstrapReporter({
      registration,
      logger,
      encrypt: (_token: string, key: string) => {
        if (key === 'key-b') throw new Error('broken key')
        return 'ciphertext-a'
      },
    })

    await expect(reporter.report('host-1', TOKEN)).resolves.toBe('reported')
    const items = registration.bootstrapPuts[0]!.items
    expect(items).toHaveLength(1)
    expect(items[0]!.deviceId).toBe(DEVICE_ID)
    expect(logger.messages('info').join('\n')).toContain('skipped 1 device(s)')
  })
})

interface Harness {
  orchestrator: HostOrchestrator
  store: MemoryStateStore
  registration: FakeRegistrationClient
  logger: FakeLogger
}

async function readyHarness(): Promise<Harness> {
  const clock = new FakeClock()
  const store = new MemoryStateStore()
  const registration = new FakeRegistrationClient()
  const network = new FakeNetworkSource()
  network.addresses = [globalAddress('2a01:4f8:1::1')]
  const logger = new FakeLogger()
  const dsh = new FakeDshAdapter({
    host: '127.0.0.1',
    port: 3080,
    publicUrl: 'http://127.0.0.1:3080/',
    trustedHosts: ['localhost'],
  })
  const orchestrator = new HostOrchestrator({
    config: CONFIG,
    store,
    registration,
    dsh,
    network,
    acme: new FakeCertificateManager(),
    codeDisplay: new FakeCodeDisplay(),
    clock,
    logger,
    version: '0.1.0',
    hostName: 'test-host',
    launchToken: { token: () => null },
  })
  // A previously bound, ready host as a restart finds it.
  store.hostToken = 'device-token'
  await store.updateState({
    state: 'ready',
    host: HOST,
    certificate: {
      notBefore: new Date(Date.UTC(2026, 0, 1)).toISOString(),
      notAfter: new Date(Date.UTC(2026, 3, 1)).toISOString(),
    },
  })
  return { orchestrator, store, registration, logger }
}

describe('orchestrator wiring (§16.3)', () => {
  it('relays on token change, retries on the next change, and exposes the fragment link', async () => {
    const { orchestrator, registration } = await readyHarness()
    const phone = await generatePhoneKey()
    registration.bootstrapDeviceKeys = [{ deviceId: DEVICE_ID, publicKeySpkiB64url: phone.spkiB64url }]

    await orchestrator.restore()
    expect(orchestrator.status().bootstrapUrl).toBeNull()

    await orchestrator.setLaunchToken(TOKEN)
    expect(registration.bootstrapPuts).toHaveLength(1)
    await expect(
      decryptAsPhone(registration.bootstrapPuts[0]!.items[0]!.ciphertextB64url, phone.privateKey),
    ).resolves.toBe(TOKEN)

    // §16.3: the link is `<PUBLIC_URL>/app/#bootstrap=<hostId>.<token>` (fragment).
    expect(orchestrator.status().bootstrapUrl).toBe(
      `https://api.example.test/app/#bootstrap=${HOST.hostId}.${TOKEN}`,
    )

    // A changed token is one more relay.
    registration.bootstrapDeviceKeys = [{ deviceId: DEVICE_ID, publicKeySpkiB64url: phone.spkiB64url }]
    await orchestrator.setLaunchToken('B'.repeat(43))
    expect(registration.bootstrapPuts).toHaveLength(2)
  })

  it('keeps the host ready when the relay fails and retries on demand', async () => {
    const { orchestrator, registration } = await readyHarness()
    const phone = await generatePhoneKey()
    registration.bootstrapDeviceKeys = [{ deviceId: DEVICE_ID, publicKeySpkiB64url: phone.spkiB64url }]
    registration.bootstrapPutError = new Error('service down')

    await orchestrator.restore()
    await expect(orchestrator.setLaunchToken(TOKEN)).resolves.toBeUndefined()
    expect(orchestrator.state).toBe('ready')
    expect(registration.bootstrapPuts).toHaveLength(1)

    // Next token/address change retries and succeeds.
    registration.bootstrapPutError = null
    await orchestrator.reportBootstrap()
    expect(registration.bootstrapPuts).toHaveLength(2)
    await expect(
      decryptAsPhone(registration.bootstrapPuts[1]!.items[0]!.ciphertextB64url, phone.privateKey),
    ).resolves.toBe(TOKEN)
  })
})
