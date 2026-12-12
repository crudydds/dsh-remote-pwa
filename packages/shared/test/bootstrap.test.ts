import { describe, expect, it } from 'vitest'
import {
  BootstrapCiphertextResponseSchema,
  BootstrapKeysResponseSchema,
  BootstrapPublicKeyRequestSchema,
  BootstrapPutRequestSchema,
} from '../src/index.ts'

const UID = '00000000-0000-4000-8000-000000000001'
const WHEN = '2026-12-10T12:00:00Z'
const KEY = 'A'.repeat(64)
const CIPHERTEXT = 'B'.repeat(64)

describe('BootstrapPublicKeyRequestSchema (§16.1)', () => {
  it('accepts a base64url SPKI public key', () => {
    expect(BootstrapPublicKeyRequestSchema.safeParse({ publicKeySpkiB64url: KEY }).success).toBe(true)
  })

  it('rejects a key shorter than 64 characters', () => {
    expect(
      BootstrapPublicKeyRequestSchema.safeParse({ publicKeySpkiB64url: 'A'.repeat(63) }).success,
    ).toBe(false)
  })

  it('rejects a key longer than 2048 characters', () => {
    expect(
      BootstrapPublicKeyRequestSchema.safeParse({ publicKeySpkiB64url: 'A'.repeat(2049) }).success,
    ).toBe(false)
  })
})

describe('BootstrapKeysResponseSchema (§16.1)', () => {
  it('accepts devices that registered a public key', () => {
    const value = { keys: [{ deviceId: UID, publicKeySpkiB64url: KEY }] }
    expect(BootstrapKeysResponseSchema.safeParse(value).success).toBe(true)
  })

  it('accepts an empty list (no bound device with a key)', () => {
    expect(BootstrapKeysResponseSchema.safeParse({ keys: [] }).success).toBe(true)
  })

  it('rejects a non-UUID deviceId', () => {
    const value = { keys: [{ deviceId: 'nope', publicKeySpkiB64url: KEY }] }
    expect(BootstrapKeysResponseSchema.safeParse(value).success).toBe(false)
  })

  it('rejects a short public key', () => {
    const value = { keys: [{ deviceId: UID, publicKeySpkiB64url: 'A'.repeat(63) }] }
    expect(BootstrapKeysResponseSchema.safeParse(value).success).toBe(false)
  })
})

describe('BootstrapPutRequestSchema (§16.1)', () => {
  const item = () => ({ deviceId: UID, ciphertextB64url: CIPHERTEXT })

  it('accepts a ciphertext batch', () => {
    expect(BootstrapPutRequestSchema.safeParse({ items: [item()] }).success).toBe(true)
  })

  it('accepts at most 64 items', () => {
    expect(BootstrapPutRequestSchema.safeParse({ items: Array.from({ length: 64 }, item) }).success).toBe(true)
  })

  it('rejects more than 64 items', () => {
    expect(BootstrapPutRequestSchema.safeParse({ items: Array.from({ length: 65 }, item) }).success).toBe(false)
  })

  it('rejects a ciphertext shorter than 64 characters', () => {
    expect(
      BootstrapPutRequestSchema.safeParse({ items: [{ ...item(), ciphertextB64url: 'B'.repeat(63) }] })
        .success,
    ).toBe(false)
  })

  it('rejects a ciphertext longer than 8192 characters', () => {
    expect(
      BootstrapPutRequestSchema.safeParse({ items: [{ ...item(), ciphertextB64url: 'B'.repeat(8193) }] })
        .success,
    ).toBe(false)
  })

  it('rejects a non-UUID deviceId', () => {
    const value = { items: [{ deviceId: 'nope', ciphertextB64url: CIPHERTEXT }] }
    expect(BootstrapPutRequestSchema.safeParse(value).success).toBe(false)
  })
})

describe('BootstrapCiphertextResponseSchema (§16.1)', () => {
  it('accepts a ciphertext with its update timestamp', () => {
    const value = { ciphertextB64url: CIPHERTEXT, updatedAt: WHEN }
    expect(BootstrapCiphertextResponseSchema.safeParse(value).success).toBe(true)
  })

  it('rejects an empty ciphertext', () => {
    expect(
      BootstrapCiphertextResponseSchema.safeParse({ ciphertextB64url: '', updatedAt: WHEN }).success,
    ).toBe(false)
  })

  it('rejects a ciphertext longer than 8192 characters', () => {
    expect(
      BootstrapCiphertextResponseSchema.safeParse({
        ciphertextB64url: 'B'.repeat(8193),
        updatedAt: WHEN,
      }).success,
    ).toBe(false)
  })

  it('rejects a non-ISO updatedAt', () => {
    expect(
      BootstrapCiphertextResponseSchema.safeParse({ ciphertextB64url: CIPHERTEXT, updatedAt: 'yesterday' })
        .success,
    ).toBe(false)
  })
})
