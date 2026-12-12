/**
 * Browser-side auth orchestration.
 *
 * Everything risky (WebCrypto key generation, signing, Passkey ceremonies, IndexedDB)
 * is behind ports, so the flows can be tested with fakes and the pages stay thin.
 *
 * Flow shapes follow docs/CONTRACTS.md §2.1 plus the T5 task list:
 *   register: redeem → sign → /auth/device → Passkey create → verify(attestation)
 *   login:    /auth/challenge → sign → /auth/device → get(options) → verify(assertion)
 *   recover:  /auth/recover (rotates the key) → same as register
 */
import type {
  PasskeyOptions,
  PasskeyVerifyRequest,
  PasskeyVerifyResponse,
  WebAuthnAssertionResponse,
  WebAuthnAttestationResponse,
} from '@dsh-link/shared'

import { ApiError, describeError, type AuthApi } from './api.js'
import {
  buildDeviceAuthRequest,
  buildRecoverRequest,
  buildRedeemRequest,
  exportPublicKeyJwk,
  generateDeviceKey,
  signChallenge,
  type DeviceIdentity,
} from './device-key.js'
import type { DeviceKeyStore, StoredDeviceKey } from './key-store.js'
import { isCreationOptions, type PasskeyCeremony } from './passkey.js'

export interface AuthFlowPorts {
  readonly api: AuthApi
  readonly keys: DeviceKeyStore
  readonly ceremony: PasskeyCeremony
  readonly identity: DeviceIdentity
  readonly now?: () => number
}

export interface ProgressOptions {
  readonly onProgress?: (message: string) => void
}

export interface AuthResult {
  readonly deviceId: string
  readonly recoveryCodes: readonly string[]
  readonly warning?: string
}

export interface LoginResult {
  readonly deviceId: string
  readonly sessionExpiresAt: string
  /** True when the device had no Passkey and one was registered during login. */
  readonly passkeyRegistered: boolean
}

type VerifyCredential =
  | { readonly attestation: WebAuthnAttestationResponse }
  | { readonly assertion: WebAuthnAssertionResponse }

interface VerifyCall {
  readonly deviceId: string
  readonly challenge: string
  readonly credential: VerifyCredential
}

function buildVerifyRequest(call: VerifyCall, challenge: string): PasskeyVerifyRequest {
  if ('attestation' in call.credential) {
    return { deviceId: call.deviceId, challenge, attestation: call.credential.attestation }
  }
  return { deviceId: call.deviceId, challenge, assertion: call.credential.assertion }
}

/**
 * `POST /v1/auth/passkey/verify` needs a `challenge` field but the contract does not
 * say whether it means the WebAuthn challenge (already inside the credential) or the
 * device challenge. We send the WebAuthn challenge (the only one still unconsumed at
 * this point) and retry exactly once with the device challenge if the server rejects
 * it as a signature/request problem.
 */
async function verifyPasskeyWithFallback(
  api: AuthApi,
  call: VerifyCall,
  fallbackChallenge?: string,
): Promise<PasskeyVerifyResponse> {
  try {
    return await api.verifyPasskey(buildVerifyRequest(call, call.challenge))
  } catch (error) {
    if (fallbackChallenge === undefined || fallbackChallenge === call.challenge) throw error
    if (!(error instanceof ApiError)) throw error
    if (error.code !== 'invalid_signature' && error.code !== 'invalid_request') throw error
    return await api.verifyPasskey(buildVerifyRequest(call, fallbackChallenge))
  }
}

function createRecord(
  deviceId: string,
  privateKey: CryptoKey,
  publicKeyJwk: StoredDeviceKey['publicKeyJwk'],
  identity: DeviceIdentity,
  now: (() => number) | undefined,
): StoredDeviceKey {
  return {
    deviceId,
    privateKey,
    publicKeyJwk,
    deviceName: identity.deviceName,
    platform: identity.platform,
    createdAt: new Date(now?.() ?? Date.now()).toISOString(),
  }
}

/** Generate a key pair and export only its public JWK. */
async function createDeviceKey(): Promise<{
  privateKey: CryptoKey
  publicKeyJwk: StoredDeviceKey['publicKeyJwk']
}> {
  const { privateKey, publicKey } = await generateDeviceKey()
  const publicKeyJwk = await exportPublicKeyJwk(publicKey)
  return { privateKey, publicKeyJwk }
}

async function safeRecoveryCodes(
  ports: AuthFlowPorts,
  deviceId: string,
): Promise<{ codes: readonly string[]; warning?: string }> {
  try {
    return { codes: await ensureRecoveryCodes(ports, deviceId) }
  } catch (error) {
    return {
      codes: [],
      warning: `未能获取恢复码：${describeError(error)}。可以稍后在登录页重新生成。`,
    }
  }
}

/**
 * Read one-time recovery codes. The endpoint is `stepup`: if this session has not
 * asserted a Passkey in the last five minutes, perform an assertion and retry once.
 */
export async function ensureRecoveryCodes(ports: AuthFlowPorts, deviceId: string): Promise<string[]> {
  try {
    const response = await ports.api.requestRecoveryCodes()
    return [...response.codes]
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 403) throw error
    await stepUpWithPasskey(ports, deviceId)
    const response = await ports.api.requestRecoveryCodes()
    return [...response.codes]
  }
}

async function stepUpWithPasskey(ports: AuthFlowPorts, deviceId: string): Promise<void> {
  const { passkeyOptions } = await ports.api.getPasskeyOptions(deviceId)
  if (isCreationOptions(passkeyOptions)) {
    throw new ApiError('forbidden', '本机还没有 Passkey，无法完成二次验证', { status: 403 })
  }
  const assertion = await ports.ceremony.get(passkeyOptions)
  await verifyPasskeyWithFallback(ports.api, {
    deviceId,
    challenge: passkeyOptions.challenge,
    credential: { assertion },
  })
}

async function registerPasskey(
  ports: AuthFlowPorts,
  deviceId: string,
  options: PasskeyOptions,
  fallbackChallenge: string,
  progress: (message: string) => void,
): Promise<PasskeyVerifyResponse> {
  if (!isCreationOptions(options)) {
    throw new ApiError('conflict', '该设备已经有 Passkey，请使用「用 Passkey 登录」', { status: 409 })
  }
  progress('正在创建 Passkey（面容 / 指纹 / 系统 PIN）…')
  const attestation = await ports.ceremony.create(options)
  progress('正在确认 Passkey…')
  return await verifyPasskeyWithFallback(
    ports.api,
    { deviceId, challenge: options.challenge, credential: { attestation } },
    fallbackChallenge,
  )
}

/** Redeem an invite and complete the first login (device key + Passkey + codes). */
export async function registerDeviceWithInvite(
  inviteCode: string,
  ports: AuthFlowPorts,
  options: ProgressOptions = {},
): Promise<AuthResult> {
  const progress = options.onProgress ?? (() => {})
  progress('正在生成设备密钥…')
  const { privateKey, publicKeyJwk } = await createDeviceKey()

  progress('正在兑换邀请码…')
  const redeemed = await ports.api.redeemInvite(
    buildRedeemRequest({ inviteCode, identity: ports.identity, publicKeyJwk }),
  )

  // Persist immediately: the invite is single-use, so a lost key here orphans the
  // device. The key can be reused to retry the Passkey step after a failure.
  await ports.keys.save(createRecord(redeemed.deviceId, privateKey, publicKeyJwk, ports.identity, ports.now))

  progress('正在用设备密钥签名…')
  const signature = await signChallenge(privateKey, redeemed.challenge)
  const deviceVerification = await ports.api.verifyDevice(
    buildDeviceAuthRequest(redeemed.deviceId, redeemed.challenge, signature),
  )

  await registerPasskey(
    ports,
    redeemed.deviceId,
    deviceVerification.passkeyOptions,
    redeemed.challenge,
    progress,
  )

  const recovery = await safeRecoveryCodes(ports, redeemed.deviceId)
  return {
    deviceId: redeemed.deviceId,
    recoveryCodes: recovery.codes,
    ...(recovery.warning === undefined ? {} : { warning: recovery.warning }),
  }
}

/** Returning-device login: device signature + Passkey assertion. */
export async function loginWithPasskey(
  ports: AuthFlowPorts,
  options: ProgressOptions = {},
): Promise<LoginResult> {
  const progress = options.onProgress ?? (() => {})
  const record = await ports.keys.loadCurrent()
  if (record === null) {
    throw new ApiError('unauthorized', '本机没有设备密钥，请用邀请码注册或用恢复码恢复', { status: 401 })
  }

  progress('正在向服务器申请挑战…')
  const challenge = await ports.api.requestChallenge(record.deviceId)
  progress('正在用设备密钥签名…')
  const signature = await signChallenge(record.privateKey, challenge.challenge)

  let passkeyOptions: PasskeyOptions
  try {
    const deviceVerification = await ports.api.verifyDevice(
      buildDeviceAuthRequest(record.deviceId, challenge.challenge, signature),
    )
    passkeyOptions = deviceVerification.passkeyOptions
  } catch (error) {
    // Documented fallback (T5 task list): fetch request options directly when the
    // server's device endpoint does not return them.
    const fallbackCodes = ['not_found', 'conflict', 'invalid_request', 'invalid_signature']
    const canFallback =
      error instanceof ApiError && fallbackCodes.includes(error.code) && error.status !== 401
    if (!canFallback) throw error
    passkeyOptions = (await ports.api.getPasskeyOptions(record.deviceId)).passkeyOptions
  }

  if (isCreationOptions(passkeyOptions)) {
    const verified = await registerPasskey(
      ports,
      record.deviceId,
      passkeyOptions,
      challenge.challenge,
      progress,
    )
    return {
      deviceId: record.deviceId,
      sessionExpiresAt: verified.sessionExpiresAt,
      passkeyRegistered: true,
    }
  }

  progress('正在验证 Passkey…')
  const assertion = await ports.ceremony.get(passkeyOptions)
  progress('正在确认登录…')
  const verified = await verifyPasskeyWithFallback(
    ports.api,
    {
      deviceId: record.deviceId,
      challenge: passkeyOptions.challenge,
      credential: { assertion },
    },
    challenge.challenge,
  )
  return {
    deviceId: record.deviceId,
    sessionExpiresAt: verified.sessionExpiresAt,
    passkeyRegistered: false,
  }
}

/** Recovery-code login: rotates the key under the same device id, then first login. */
export async function recoverDeviceWithCode(
  recoveryCode: string,
  ports: AuthFlowPorts,
  options: ProgressOptions = {},
): Promise<AuthResult> {
  const progress = options.onProgress ?? (() => {})
  progress('正在生成新的设备密钥…')
  const { privateKey, publicKeyJwk } = await createDeviceKey()

  progress('正在提交恢复码…')
  const recovered = await ports.api.recoverDevice(
    buildRecoverRequest({ recoveryCode: recoveryCode.trim(), identity: ports.identity, publicKeyJwk }),
  )

  // Key rotation: same deviceId, brand-new key. The old key is already invalid.
  await ports.keys.save(createRecord(recovered.deviceId, privateKey, publicKeyJwk, ports.identity, ports.now))

  progress('正在用新设备密钥签名…')
  const signature = await signChallenge(privateKey, recovered.challenge)
  const deviceVerification = await ports.api.verifyDevice(
    buildDeviceAuthRequest(recovered.deviceId, recovered.challenge, signature),
  )

  await registerPasskey(
    ports,
    recovered.deviceId,
    deviceVerification.passkeyOptions,
    recovered.challenge,
    progress,
  )

  const recovery = await safeRecoveryCodes(ports, recovered.deviceId)
  return {
    deviceId: recovered.deviceId,
    recoveryCodes: recovery.codes,
    ...(recovery.warning === undefined ? {} : { warning: recovery.warning }),
  }
}
