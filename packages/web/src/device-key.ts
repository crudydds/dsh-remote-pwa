/**
 * Device identity: an ECDSA P-256 key pair that never leaves the browser.
 *
 * The private key is generated with `extractable: false`, so no script (including
 * this one, after generation) can read it back out of the CryptoKey. Only the public
 * JWK is exported and submitted. Signatures are ECDSA-SHA256 over the UTF-8 bytes of
 * the challenge, base64url encoded — the WebCrypto standard format (raw `r || s`).
 */
import {
  PublicKeyJwkSchema,
  type AuthDeviceRequest,
  type AuthRecoverRequest,
  type InviteRedeemRequest,
  type PublicKeyJwk,
} from '@dsh-link/shared'

import { bufferToBase64Url, bytesToArrayBuffer, utf8Bytes } from './base64url.js'

export const DEVICE_KEY_GENERATION = { name: 'ECDSA', namedCurve: 'P-256' } as const

export const DEVICE_SIGN_ALGORITHM = { name: 'ECDSA', hash: 'SHA-256' } as const

export const DEVICE_KEY_USAGES: readonly KeyUsage[] = ['sign']

export interface GeneratedDeviceKey {
  readonly privateKey: CryptoKey
  readonly publicKey: CryptoKey
}

/** Platform label reported to the server (`PlatformSchema`: 1..32 chars). */
export interface DeviceIdentity {
  readonly deviceName: string
  readonly platform: string
}

export interface NavigatorLike {
  readonly userAgent?: string
  readonly platform?: string
  readonly maxTouchPoints?: number
}

export class DeviceKeyError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DeviceKeyError'
  }
}

/** Generate the non-extractable device key pair. */
export async function generateDeviceKey(subtle: SubtleCrypto = crypto.subtle): Promise<GeneratedDeviceKey> {
  const pair = (await subtle.generateKey(DEVICE_KEY_GENERATION, false, ['sign', 'verify'])) as CryptoKeyPair
  return { privateKey: pair.privateKey, publicKey: pair.publicKey }
}

/** Export the public half as a P-256 JWK (never contains the private scalar). */
export async function exportPublicKeyJwk(
  publicKey: CryptoKey,
  subtle: SubtleCrypto = crypto.subtle,
): Promise<PublicKeyJwk> {
  if (publicKey.type !== 'public') {
    throw new DeviceKeyError('只能导出公钥')
  }
  const jwk = await subtle.exportKey('jwk', publicKey)
  const parsed = PublicKeyJwkSchema.safeParse(jwk)
  if (!parsed.success) {
    throw new DeviceKeyError('生成的公钥不是 P-256 JWK')
  }
  return parsed.data
}

/** Sign a challenge string; returns unpadded base64url. */
export async function signChallenge(
  privateKey: CryptoKey,
  challenge: string,
  subtle: SubtleCrypto = crypto.subtle,
): Promise<string> {
  if (privateKey.type !== 'private') {
    throw new DeviceKeyError('签名必须使用私钥')
  }
  const signature = await subtle.sign(
    DEVICE_SIGN_ALGORITHM,
    privateKey,
    bytesToArrayBuffer(utf8Bytes(challenge)),
  )
  return bufferToBase64Url(signature)
}

export interface RedeemRequestInput {
  readonly inviteCode: string
  readonly identity: DeviceIdentity
  readonly publicKeyJwk: PublicKeyJwk
}

/** `POST /v1/invites/redeem` body. Deliberately contains no private material. */
export function buildRedeemRequest(input: RedeemRequestInput): InviteRedeemRequest {
  return {
    inviteCode: input.inviteCode,
    deviceName: input.identity.deviceName,
    publicKeyJwk: input.publicKeyJwk,
    platform: input.identity.platform,
  }
}

export interface RecoverRequestInput {
  readonly recoveryCode: string
  readonly identity: DeviceIdentity
  readonly publicKeyJwk: PublicKeyJwk
}

/** `POST /v1/auth/recover` body. Same shape as redemption, so no private material. */
export function buildRecoverRequest(input: RecoverRequestInput): AuthRecoverRequest {
  return {
    recoveryCode: input.recoveryCode,
    deviceName: input.identity.deviceName,
    publicKeyJwk: input.publicKeyJwk,
    platform: input.identity.platform,
  }
}

/** `POST /v1/auth/device` body: exactly the three contract fields. */
export function buildDeviceAuthRequest(
  deviceId: string,
  challenge: string,
  signature: string,
): AuthDeviceRequest {
  return { deviceId, challenge, signature }
}

/**
 * Collect a human-readable device name and platform label from the user agent.
 * Kept pure (takes a navigator-like object) so it is unit-testable.
 */
export function detectDeviceIdentity(nav: NavigatorLike = navigator): DeviceIdentity {
  const userAgent = (nav.userAgent ?? '').toLowerCase()
  if (userAgent.includes('iphone')) return { deviceName: 'iPhone', platform: 'ios' }
  if (userAgent.includes('ipad')) return { deviceName: 'iPad', platform: 'ios' }
  if (userAgent.includes('android')) return { deviceName: 'Android 手机', platform: 'android' }
  if (userAgent.includes('macintosh') || userAgent.includes('mac os x')) {
    return { deviceName: 'Mac 浏览器', platform: 'macos' }
  }
  if (userAgent.includes('windows')) return { deviceName: 'Windows 浏览器', platform: 'windows' }
  if (userAgent.includes('linux')) return { deviceName: 'Linux 浏览器', platform: 'linux' }
  return { deviceName: '浏览器', platform: 'web' }
}
