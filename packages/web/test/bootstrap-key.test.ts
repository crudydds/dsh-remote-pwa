import { createPublicKey, publicEncrypt, constants as cryptoConstants, webcrypto } from 'node:crypto'
import { describe, expect, it } from 'vitest'

import { base64UrlToBytes, bytesToBase64Url, bytesToArrayBuffer } from '../src/base64url.ts'
import {
  BOOTSTRAP_KEY_GENERATION,
  createMemoryBootstrapKeyStore,
  decryptBootstrapToken,
  exportBootstrapPublicKey,
  generateBootstrapKey,
} from '../src/bootstrap-key.ts'

/** The subtle implementation the phone uses; Node's WebCrypto in tests. */
const subtle: SubtleCrypto = webcrypto.subtle as unknown as SubtleCrypto

/**
 * The plugin side of the relay (§16.3): Node `crypto.publicEncrypt` with
 * RSA-OAEP / SHA-256 over the registered SPKI public key.
 *
 * The SPKI bytes are DER, so Node needs the key wrapped into a `KeyObject`.
 */
function publicEncryptOaep(spkiB64url: string, plaintext: string): Uint8Array {
  const key = createPublicKey({
    key: base64UrlToBytes(spkiB64url),
    format: 'der',
    type: 'spki',
  })
  return publicEncrypt(
    {
      key,
      oaepHash: 'sha256',
      padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING,
    },
    new TextEncoder().encode(plaintext),
  )
}

describe('bootstrap key', () => {
  it('generates a non-extractable RSA-OAEP-256 / 2048 pair', async () => {
    const { privateKey, publicKey } = await generateBootstrapKey(subtle)

    expect(privateKey.type).toBe('private')
    expect(privateKey.extractable).toBe(false)
    expect(privateKey.algorithm).toMatchObject({
      name: 'RSA-OAEP',
      modulusLength: 2048,
    })
    expect((privateKey.algorithm as { hash?: { name?: string } }).hash?.name).toBe('SHA-256')
    expect(publicKey.type).toBe('public')

    await expect(subtle.exportKey('pkcs8', privateKey)).rejects.toThrow()
  })

  it('exports the public key as SPKI base64url', async () => {
    const { publicKey } = await generateBootstrapKey(subtle)
    const spki = await exportBootstrapPublicKey(publicKey, subtle)

    expect(spki).toMatch(/^[A-Za-z0-9_-]+$/)
    expect(spki.length).toBeGreaterThanOrEqual(64)
    expect(spki.length).toBeLessThanOrEqual(2048)

    // The exported bytes must import again as the same public key.
    const imported = await subtle.importKey(
      'spki',
      bytesToArrayBuffer(base64UrlToBytes(spki)),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt'],
    )
    expect(imported.type).toBe('public')
  })

  it('uses the contract algorithm parameters', () => {
    expect(BOOTSTRAP_KEY_GENERATION.name).toBe('RSA-OAEP')
    expect(BOOTSTRAP_KEY_GENERATION.modulusLength).toBe(2048)
    expect(BOOTSTRAP_KEY_GENERATION.hash).toBe('SHA-256')
    expect([...BOOTSTRAP_KEY_GENERATION.publicExponent]).toEqual([1, 0, 1])
  })
})

describe('decryptBootstrapToken', () => {
  it('decrypts a ciphertext produced by Node crypto.publicEncrypt (RSA-OAEP-256)', async () => {
    const { privateKey, publicKey } = await generateBootstrapKey(subtle)
    const spki = await exportBootstrapPublicKey(publicKey, subtle)
    const token = 'nT3pQ2vXk8sR1wY6zA4bC7dE9fG0hJ2l'

    // The plugin side (§16.3): Node `crypto.publicEncrypt` with OAEP/SHA-256.
    const ciphertext = publicEncryptOaep(spki, token)
    const ciphertextB64url = bytesToBase64Url(ciphertext)

    expect(ciphertextB64url.length).toBeGreaterThanOrEqual(64)

    const plaintext = await decryptBootstrapToken(privateKey, ciphertextB64url, subtle)
    expect(plaintext).toBe(token)
  })

  it('reports a failure instead of throwing raw crypto errors', async () => {
    const { privateKey, publicKey } = await generateBootstrapKey(subtle)
    const spki = await exportBootstrapPublicKey(publicKey, subtle)
    const token = 'another-token-value'

    const ciphertext = publicEncryptOaep(spki, token)

    // Flip one byte of the ciphertext: decryption must fail cleanly.
    const bytes = new Uint8Array(ciphertext)
    bytes[10] = (bytes[10] + 1) % 256
    const tampered = bytesToBase64Url(bytes)

    await expect(decryptBootstrapToken(privateKey, tampered, subtle)).rejects.toThrow(
      /解密失败/,
    )
  })

  it('rejects a ciphertext that is not a valid base64url payload', async () => {
    const { privateKey } = await generateBootstrapKey(subtle)
    await expect(decryptBootstrapToken(privateKey, 'not-base64url!!', subtle)).rejects.toThrow()
  })
})

describe('memory bootstrap key store', () => {
  it('stores and reloads a key by device id', async () => {
    const store = createMemoryBootstrapKeyStore()
    const { privateKey, publicKey } = await generateBootstrapKey(subtle)
    const publicKeySpkiB64url = await exportBootstrapPublicKey(publicKey, subtle)

    expect(await store.load('device-a')).toBeNull()

    await store.save({
      deviceId: 'device-a',
      privateKey,
      publicKeySpkiB64url,
      createdAt: '2026-12-11T00:00:00.000Z',
    })

    const loaded = await store.load('device-a')
    expect(loaded?.publicKeySpkiB64url).toBe(publicKeySpkiB64url)

    await store.clear('device-a')
    expect(await store.load('device-a')).toBeNull()
  })
})
