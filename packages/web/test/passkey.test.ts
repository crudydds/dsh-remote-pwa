import { describe, expect, it } from 'vitest'

import type { PasskeyOptions, WebAuthnCreationOptions, WebAuthnRequestOptions } from '@dsh-link/shared'

import { base64UrlToBytes } from '../src/base64url.ts'
import {
  createBrowserPasskeyCeremony,
  isCreationOptions,
  isRequestOptions,
  serializeAssertion,
  serializeAttestation,
  toCreationOptions,
  toRequestOptions,
  type CredentialContainer,
} from '../src/passkey.ts'

const creationOptions: WebAuthnCreationOptions = {
  challenge: 'Y2hhbGxlbmdl',
  rp: { id: 'api.example.com', name: 'dsh-link' },
  user: { id: 'dXNlcg', name: 'device', displayName: '手机' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  authenticatorSelection: { userVerification: 'preferred', residentKey: 'preferred' },
  timeout: 60_000,
  excludeCredentials: [{ id: 'b2xk', type: 'public-key', transports: ['internal'] }],
}

const requestOptions: WebAuthnRequestOptions = {
  challenge: 'bG9naW4',
  rpId: 'api.example.com',
  allowCredentials: [{ id: 'Y3JlZA', type: 'public-key' }],
  userVerification: 'preferred',
}

function asBuffer(source: BufferSource | undefined): Uint8Array | null {
  if (source === undefined) return null
  if (source instanceof ArrayBuffer) return new Uint8Array(source)
  return new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
}

function fakeCredential(kind: 'attestation' | 'assertion'): PublicKeyCredential {
  const rawId = new Uint8Array([1, 2, 3]).buffer
  const credential =
    kind === 'attestation'
      ? {
          id: 'cred-1',
          rawId,
          type: 'public-key',
          response: {
            clientDataJSON: new Uint8Array([123, 125]).buffer,
            attestationObject: new Uint8Array([4, 5, 6]).buffer,
            getTransports: () => ['internal'],
            getPublicKey: () => null,
            getPublicKeyAlgorithm: () => -7,
          },
          getClientExtensionResults: () => ({ credProps: { rk: true } }),
          authenticatorAttachment: 'platform',
        }
      : {
          id: 'cred-1',
          rawId,
          type: 'public-key',
          response: {
            clientDataJSON: new Uint8Array([123, 125]).buffer,
            authenticatorData: new Uint8Array([7, 8]).buffer,
            signature: new Uint8Array([9, 10]).buffer,
            userHandle: null,
          },
          getClientExtensionResults: () => ({}),
          authenticatorAttachment: 'platform',
        }
  return credential as unknown as PublicKeyCredential
}

describe('passkey option conversion', () => {
  it('distinguishes creation from request options', () => {
    expect(isCreationOptions(creationOptions)).toBe(true)
    expect(isRequestOptions(creationOptions)).toBe(false)
    expect(isCreationOptions(requestOptions)).toBe(false)
    expect(isRequestOptions(requestOptions)).toBe(true)
  })

  it('converts creation options and forces user verification', () => {
    const converted = toCreationOptions(creationOptions)

    expect([...asBuffer(converted.challenge)!]).toEqual([...base64UrlToBytes(creationOptions.challenge)])
    expect(converted.authenticatorSelection?.userVerification).toBe('required')
    expect(converted.authenticatorSelection?.residentKey).toBe('preferred')
    expect(converted.rp).toEqual({ id: 'api.example.com', name: 'dsh-link' })
    expect([...asBuffer(converted.user.id)!]).toEqual([...base64UrlToBytes(creationOptions.user.id)])
    expect([...asBuffer(converted.excludeCredentials?.[0]?.id)!]).toEqual(
      [...base64UrlToBytes('b2xk')],
    )
  })

  it('converts request options with the allow list and defaults to required verification', () => {
    const converted = toRequestOptions(requestOptions)

    expect([...asBuffer(converted.challenge)!]).toEqual([...base64UrlToBytes(requestOptions.challenge)])
    expect(converted.rpId).toBe('api.example.com')
    expect(converted.userVerification).toBe('required')
    expect([...asBuffer(converted.allowCredentials?.[0]?.id)!]).toEqual([
      ...base64UrlToBytes('Y3JlZA'),
    ])
  })
})

describe('passkey serialization', () => {
  it('serializes an attestation response with base64url fields', () => {
    const response = serializeAttestation(fakeCredential('attestation'))

    expect(response.id).toBe('cred-1')
    expect(response.rawId).toBe('AQID')
    expect(response.response.clientDataJSON).toBe('e30')
    expect(response.response.attestationObject).toBe('BAUG')
    expect(response.response.transports).toEqual(['internal'])
    expect(response.response.publicKeyAlgorithm).toBe(-7)
    expect(response.response.publicKey).toBeUndefined()
    expect(response.authenticatorAttachment).toBe('platform')
  })

  it('serializes an assertion response and omits a null userHandle', () => {
    const response = serializeAssertion(fakeCredential('assertion'))

    expect(response.rawId).toBe('AQID')
    expect(response.response.authenticatorData).toBe('Bwg')
    expect(response.response.signature).toBe('CQo')
    expect(response.response.userHandle).toBeUndefined()
    expect(response.clientExtensionResults).toBeUndefined()
  })
})

describe('createBrowserPasskeyCeremony', () => {
  it('creates a credential and returns the wire format', async () => {
    const container: CredentialContainer = {
      create: async () => fakeCredential('attestation'),
      get: async () => null,
    }
    const ceremony = createBrowserPasskeyCeremony(container)

    const attestation = await ceremony.create(creationOptions)

    expect(attestation.response.attestationObject).toBe('BAUG')
  })

  it('rejects creation options for login and request options for registration', async () => {
    const container: CredentialContainer = { create: async () => null, get: async () => null }
    const ceremony = createBrowserPasskeyCeremony(container)

    await expect(ceremony.get(creationOptions)).rejects.toThrow()
    await expect(ceremony.create(requestOptions as PasskeyOptions)).rejects.toThrow()
  })

  it('surfaces a cancelled ceremony as an error', async () => {
    const container: CredentialContainer = { create: async () => null, get: async () => null }
    const ceremony = createBrowserPasskeyCeremony(container)

    await expect(ceremony.create(creationOptions)).rejects.toThrow('Passkey 创建没有完成')
  })
})
