import { describe, expect, it } from 'vitest'

import { base64UrlToBytes, bufferToBase64Url, bytesToArrayBuffer } from '../src/base64url.ts'
import {
  buildDeviceAuthRequest,
  buildRecoverRequest,
  buildRedeemRequest,
  detectDeviceIdentity,
  exportPublicKeyJwk,
  generateDeviceKey,
  signChallenge,
} from '../src/device-key.ts'

const PUBLIC_JWK = { kty: 'EC', crv: 'P-256', x: 'eA', y: 'eQ' } as const
const IDENTITY = { deviceName: 'iPhone', platform: 'ios' } as const

describe('base64url', () => {
  it('round-trips arbitrary bytes without padding', () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255])
    const encoded = bufferToBase64Url(bytesToArrayBuffer(bytes))
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/)
    expect([...base64UrlToBytes(encoded)]).toEqual([...bytes])
  })
})

describe('device key', () => {
  it('generates a P-256 key whose private half is non-extractable', async () => {
    const { privateKey, publicKey } = await generateDeviceKey()

    expect(privateKey.type).toBe('private')
    expect(privateKey.extractable).toBe(false)
    expect(privateKey.algorithm).toMatchObject({ name: 'ECDSA', namedCurve: 'P-256' })
    expect(publicKey.extractable).toBe(true)

    await expect(crypto.subtle.exportKey('jwk', privateKey)).rejects.toThrow()

    const jwk = await exportPublicKeyJwk(publicKey)
    expect(jwk).toMatchObject({ kty: 'EC', crv: 'P-256' })
    expect(jwk).not.toHaveProperty('d')
  })

  it('signs the challenge as ES256 over UTF-8 bytes and the signature verifies', async () => {
    const { privateKey, publicKey } = await generateDeviceKey()
    const challenge = 'challenge-带中文'
    const signature = await signChallenge(privateKey, challenge)

    expect(signature).toMatch(/^[A-Za-z0-9_-]+$/)

    const publicKeyJwk = await exportPublicKeyJwk(publicKey)
    const verifyKey = await crypto.subtle.importKey(
      'jwk',
      publicKeyJwk as JsonWebKey,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    )
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      bytesToArrayBuffer(base64UrlToBytes(signature)),
      new TextEncoder().encode(challenge),
    )
    expect(valid).toBe(true)
  })
})

describe('request builders', () => {
  it('never puts private key material into any request body', () => {
    const redeem = buildRedeemRequest({
      inviteCode: 'ABCDEFGHJKLMNPQRSTVWXYZ2345',
      identity: IDENTITY,
      publicKeyJwk: PUBLIC_JWK,
    })
    const recover = buildRecoverRequest({
      recoveryCode: 'recover-1',
      identity: IDENTITY,
      publicKeyJwk: PUBLIC_JWK,
    })
    const device = buildDeviceAuthRequest(
      '44444444-4444-4444-8444-444444444444',
      'device-challenge',
      'sig-_abc',
    )

    for (const body of [redeem, recover, device]) {
      const json = JSON.stringify(body)
      expect(json).not.toMatch(/"d"\s*:/)
      expect(json).not.toMatch(/privateKey|private_key/i)
    }
    expect(Object.keys(redeem).sort()).toEqual(['deviceName', 'inviteCode', 'platform', 'publicKeyJwk'])
    expect(Object.keys(recover).sort()).toEqual([
      'deviceName',
      'platform',
      'publicKeyJwk',
      'recoveryCode',
    ])
    expect(Object.keys(device).sort()).toEqual(['challenge', 'deviceId', 'signature'])
  })
})

describe('detectDeviceIdentity', () => {
  it('detects iOS, Android and desktop browsers', () => {
    expect(
      detectDeviceIdentity({
        userAgent:
          'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
      }),
    ).toEqual({ deviceName: 'iPhone', platform: 'ios' })

    expect(
      detectDeviceIdentity({
        userAgent:
          'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36',
      }),
    ).toEqual({ deviceName: 'Android 手机', platform: 'android' })

    expect(detectDeviceIdentity({ userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' })).toEqual(
      { deviceName: 'Mac 浏览器', platform: 'macos' },
    )

    expect(detectDeviceIdentity({})).toEqual({ deviceName: '浏览器', platform: 'web' })
  })
})
