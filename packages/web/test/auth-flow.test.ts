import { describe, expect, it } from 'vitest'

import type {
  AuthChallengeResponse,
  AuthDeviceResponse,
  AuthRecoverResponse,
  InviteRedeemResponse,
  PasskeyOptions,
  PasskeyVerifyRequest,
  PasskeyVerifyResponse,
  RecoveryCodesResponse,
  WebAuthnAssertionResponse,
  WebAuthnAttestationResponse,
  WebAuthnCreationOptions,
  WebAuthnRequestOptions,
} from '@dsh-link/shared'

import { ApiError, type AuthApi } from '../src/api.ts'
import {
  ensureRecoveryCodes,
  loginWithPasskey,
  recoverDeviceWithCode,
  registerDeviceWithInvite,
  type AuthFlowPorts,
} from '../src/auth-flow.ts'
import { exportPublicKeyJwk, generateDeviceKey } from '../src/device-key.ts'
import { createMemoryDeviceKeyStore, type DeviceKeyStore, type StoredDeviceKey } from '../src/key-store.ts'
import type { PasskeyCeremony } from '../src/passkey.ts'

const DEVICE_ID = '44444444-4444-4444-8444-444444444444'
const ISO = '2026-12-10T12:00:00.000Z'
const DEVICE_CHALLENGE = 'device-challenge-1'
const INVITE = '23456789ABCDEFGHJKLMNOPQRS'
const IDENTITY = { deviceName: 'iPhone', platform: 'ios' } as const

const creationOptions: WebAuthnCreationOptions = {
  challenge: 'webauthn-create',
  rp: { id: 'api.example.com', name: 'dsh-link' },
  user: { id: 'dXNlcg', name: 'device', displayName: '手机' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
}

const requestOptions: WebAuthnRequestOptions = {
  challenge: 'webauthn-login',
  rpId: 'api.example.com',
  allowCredentials: [{ id: 'Y3JlZA', type: 'public-key' }],
}

const attestationResponse: WebAuthnAttestationResponse = {
  id: 'cred-1',
  rawId: 'AQID',
  type: 'public-key',
  response: { clientDataJSON: 'e30', attestationObject: 'BAUG' },
}

const assertionResponse: WebAuthnAssertionResponse = {
  id: 'cred-1',
  rawId: 'AQID',
  type: 'public-key',
  response: { clientDataJSON: 'e30', authenticatorData: 'Bwg', signature: 'CQo' },
}

interface RecordedCall {
  readonly method: string
  readonly body?: unknown
}

function createFakeAuthApi(): { api: AuthApi; calls: RecordedCall[] } {
  const calls: RecordedCall[] = []
  const api: AuthApi = {
    async redeemInvite(body): Promise<InviteRedeemResponse> {
      calls.push({ method: 'redeemInvite', body })
      return { deviceId: DEVICE_ID, challenge: DEVICE_CHALLENGE, expiresAt: ISO }
    },
    async recoverDevice(body): Promise<AuthRecoverResponse> {
      calls.push({ method: 'recoverDevice', body })
      return { deviceId: DEVICE_ID, challenge: DEVICE_CHALLENGE, expiresAt: ISO }
    },
    async requestChallenge(deviceId): Promise<AuthChallengeResponse> {
      calls.push({ method: 'requestChallenge', body: { deviceId } })
      return { challenge: DEVICE_CHALLENGE, expiresAt: ISO }
    },
    async verifyDevice(body): Promise<AuthDeviceResponse> {
      calls.push({ method: 'verifyDevice', body })
      return { passkeyRequired: true, passkeyOptions: creationOptions }
    },
    async getPasskeyOptions(deviceId) {
      calls.push({ method: 'getPasskeyOptions', body: { deviceId } })
      return { passkeyOptions: requestOptions }
    },
    async verifyPasskey(body): Promise<PasskeyVerifyResponse> {
      calls.push({ method: 'verifyPasskey', body })
      return { sessionExpiresAt: ISO }
    },
    async requestRecoveryCodes(): Promise<RecoveryCodesResponse> {
      calls.push({ method: 'requestRecoveryCodes' })
      return { codes: ['code-1', 'code-2'] }
    },
  }
  return { api, calls }
}

interface FakeCeremony {
  readonly ceremony: PasskeyCeremony
  readonly created: PasskeyOptions[]
  readonly requested: PasskeyOptions[]
}

function createFakeCeremony(): FakeCeremony {
  const created: PasskeyOptions[] = []
  const requested: PasskeyOptions[] = []
  const ceremony: PasskeyCeremony = {
    async create(options) {
      created.push(options)
      return attestationResponse
    },
    async get(options) {
      requested.push(options)
      return assertionResponse
    },
  }
  return { ceremony, created, requested }
}

async function createStoredRecord(): Promise<StoredDeviceKey> {
  const { privateKey, publicKey } = await generateDeviceKey()
  const publicKeyJwk = await exportPublicKeyJwk(publicKey)
  return {
    deviceId: DEVICE_ID,
    privateKey,
    publicKeyJwk,
    deviceName: IDENTITY.deviceName,
    platform: IDENTITY.platform,
    createdAt: ISO,
  }
}

function ports(
  api: AuthApi,
  keys: DeviceKeyStore,
  ceremony: PasskeyCeremony,
): AuthFlowPorts {
  return { api, keys, ceremony, identity: IDENTITY }
}

function bodyJson(calls: readonly RecordedCall[]): string {
  return JSON.stringify(calls.map((call) => call.body ?? null))
}

describe('registerDeviceWithInvite', () => {
  it('runs redeem → sign → device verify → passkey create → verify → codes', async () => {
    const fake = createFakeAuthApi()
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore()

    const result = await registerDeviceWithInvite(INVITE, ports(fake.api, keys, ceremony.ceremony))

    expect(result.deviceId).toBe(DEVICE_ID)
    expect(result.recoveryCodes).toEqual(['code-1', 'code-2'])

    const redeem = fake.calls.find((call) => call.method === 'redeemInvite')?.body as {
      inviteCode: string
      deviceName: string
      platform: string
      publicKeyJwk: { kty: string; crv: string; x: string; y: string }
    }
    expect(redeem.inviteCode).toBe(INVITE)
    expect(redeem.publicKeyJwk).toMatchObject({ kty: 'EC', crv: 'P-256' })

    const verifyDevice = fake.calls.find((call) => call.method === 'verifyDevice')?.body as Record<
      string,
      unknown
    >
    expect(Object.keys(verifyDevice).sort()).toEqual(['challenge', 'deviceId', 'signature'])
    expect(verifyDevice['challenge']).toBe(DEVICE_CHALLENGE)

    const verifyPasskey = fake.calls.find((call) => call.method === 'verifyPasskey')
      ?.body as PasskeyVerifyRequest
    expect(Object.keys(verifyPasskey).sort()).toEqual(['attestation', 'challenge', 'deviceId'])
    expect(verifyPasskey.challenge).toBe('webauthn-create')
    expect('attestation' in verifyPasskey).toBe(true)

    expect(ceremony.created).toHaveLength(1)
    expect(ceremony.requested).toHaveLength(0)

    const stored = await keys.loadCurrent()
    expect(stored?.deviceId).toBe(DEVICE_ID)
    expect(stored?.privateKey.extractable).toBe(false)

    const json = bodyJson(fake.calls)
    expect(json).not.toMatch(/"d"\s*:/)
    expect(json).not.toMatch(/privateKey|private_key/i)
  })

  it('keeps the device key when the Passkey step fails, so retry is possible', async () => {
    const fake = createFakeAuthApi()
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore()
    const failing: PasskeyCeremony = {
      async create() {
        throw new Error('用户取消了 Passkey')
      },
      async get() {
        return assertionResponse
      },
    }

    await expect(registerDeviceWithInvite(INVITE, ports(fake.api, keys, failing))).rejects.toThrow(
      '用户取消了 Passkey',
    )
    expect(await keys.loadCurrent()).not.toBeNull()
    expect(ceremony.created).toHaveLength(0)
  })
})

describe('loginWithPasskey', () => {
  it('signs the challenge and verifies the assertion from the request options', async () => {
    const record = await createStoredRecord()
    const fake = createFakeAuthApi()
    fake.api.verifyDevice = async (body) => {
      fake.calls.push({ method: 'verifyDevice', body })
      return { passkeyRequired: true, passkeyOptions: requestOptions }
    }
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore([record])

    const result = await loginWithPasskey(ports(fake.api, keys, ceremony.ceremony))

    expect(result.passkeyRegistered).toBe(false)
    expect(result.sessionExpiresAt).toBe(ISO)
    expect(ceremony.requested).toHaveLength(1)
    expect(ceremony.created).toHaveLength(0)

    const verifyPasskey = fake.calls.find((call) => call.method === 'verifyPasskey')
      ?.body as PasskeyVerifyRequest
    expect(verifyPasskey.challenge).toBe('webauthn-login')
    expect('assertion' in verifyPasskey).toBe(true)

    const challenge = fake.calls.find((call) => call.method === 'requestChallenge')
    expect(challenge?.body).toEqual({ deviceId: DEVICE_ID })
    expect(bodyJson(fake.calls)).not.toMatch(/"d"\s*:/)
  })

  it('registers a Passkey when the device has none yet', async () => {
    const record = await createStoredRecord()
    const fake = createFakeAuthApi()
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore([record])

    const result = await loginWithPasskey(ports(fake.api, keys, ceremony.ceremony))

    expect(result.passkeyRegistered).toBe(true)
    expect(ceremony.created).toHaveLength(1)
    const verifyPasskey = fake.calls.find((call) => call.method === 'verifyPasskey')
      ?.body as PasskeyVerifyRequest
    expect('attestation' in verifyPasskey).toBe(true)
  })

  it('falls back to /v1/auth/passkey/options when the device endpoint does not return options', async () => {
    const record = await createStoredRecord()
    const fake = createFakeAuthApi()
    fake.api.verifyDevice = async (body) => {
      fake.calls.push({ method: 'verifyDevice', body })
      throw new ApiError('not_found', 'no passkey options here', { status: 404 })
    }
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore([record])

    await loginWithPasskey(ports(fake.api, keys, ceremony.ceremony))

    expect(fake.calls.some((call) => call.method === 'getPasskeyOptions')).toBe(true)
    expect(ceremony.requested).toHaveLength(1)
  })

  it('retries verify once with the device challenge on invalid_signature', async () => {
    const record = await createStoredRecord()
    const fake = createFakeAuthApi()
    fake.api.verifyDevice = async (body) => {
      fake.calls.push({ method: 'verifyDevice', body })
      return { passkeyRequired: true, passkeyOptions: requestOptions }
    }
    let attempts = 0
    fake.api.verifyPasskey = async (body) => {
      fake.calls.push({ method: 'verifyPasskey', body })
      attempts += 1
      if (attempts === 1) throw new ApiError('invalid_signature', 'bad challenge', { status: 400 })
      return { sessionExpiresAt: ISO }
    }
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore([record])

    await expect(
      loginWithPasskey(ports(fake.api, keys, ceremony.ceremony)),
    ).resolves.toMatchObject({ sessionExpiresAt: ISO })

    const challenges = fake.calls
      .filter((call) => call.method === 'verifyPasskey')
      .map((call) => (call.body as PasskeyVerifyRequest).challenge)
    expect(challenges).toEqual(['webauthn-login', DEVICE_CHALLENGE])
  })

  it('fails clearly when this browser has no device key', async () => {
    const fake = createFakeAuthApi()
    const ceremony = createFakeCeremony()

    await expect(
      loginWithPasskey(ports(fake.api, createMemoryDeviceKeyStore(), ceremony.ceremony)),
    ).rejects.toMatchObject({ code: 'unauthorized', status: 401 })
  })
})

describe('recoverDeviceWithCode', () => {
  it('rotates the stored key and completes the first-login flow', async () => {
    const fake = createFakeAuthApi()
    const ceremony = createFakeCeremony()
    const keys = createMemoryDeviceKeyStore()

    const result = await recoverDeviceWithCode(' recovery-code-1 ', ports(fake.api, keys, ceremony.ceremony))

    expect(result.deviceId).toBe(DEVICE_ID)
    const recover = fake.calls.find((call) => call.method === 'recoverDevice')?.body as {
      recoveryCode: string
      publicKeyJwk: Record<string, unknown>
    }
    expect(recover.recoveryCode).toBe('recovery-code-1')
    expect(recover.publicKeyJwk).not.toHaveProperty('d')

    const stored = await keys.load(DEVICE_ID)
    expect(stored).not.toBeNull()
    expect(stored?.privateKey.extractable).toBe(false)
    expect(ceremony.created).toHaveLength(1)
    expect(bodyJson(fake.calls)).not.toMatch(/"d"\s*:/)
    expect(result.recoveryCodes.length).toBeGreaterThan(0)
  })
})

describe('ensureRecoveryCodes', () => {
  it('steps up with a Passkey assertion after a 403 and retries once', async () => {
    const fake = createFakeAuthApi()
    let attempts = 0
    fake.api.requestRecoveryCodes = async () => {
      fake.calls.push({ method: 'requestRecoveryCodes' })
      attempts += 1
      if (attempts === 1) throw new ApiError('forbidden', '需要二次验证', { status: 403 })
      return { codes: ['new-code'] }
    }
    const ceremony = createFakeCeremony()

    const codes = await ensureRecoveryCodes(
      ports(fake.api, createMemoryDeviceKeyStore(), ceremony.ceremony),
      DEVICE_ID,
    )

    expect(codes).toEqual(['new-code'])
    expect(attempts).toBe(2)
    expect(fake.calls.some((call) => call.method === 'getPasskeyOptions')).toBe(true)
    expect(ceremony.requested).toHaveLength(1)
    expect(fake.calls.some((call) => call.method === 'verifyPasskey')).toBe(true)
  })

  it('does not retry non-403 failures', async () => {
    const fake = createFakeAuthApi()
    fake.api.requestRecoveryCodes = async () => {
      throw new ApiError('internal', '服务器内部错误', { status: 500 })
    }
    const ceremony = createFakeCeremony()

    await expect(
      ensureRecoveryCodes(ports(fake.api, createMemoryDeviceKeyStore(), ceremony.ceremony), DEVICE_ID),
    ).rejects.toMatchObject({ code: 'internal' })
    expect(ceremony.requested).toHaveLength(0)
  })
})
