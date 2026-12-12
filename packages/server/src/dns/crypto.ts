import { createHash, createHmac, randomUUID } from 'node:crypto'

/**
 * Thin wrappers over `node:crypto` for the two signature schemes.
 *
 * Hand-rolled SHA-1/SHA-256 was explicitly rejected: this is the code that
 * decides which address a name resolves to, so the primitives must come from
 * the platform, not from this repository.
 */

/** Aliyun signature v1: `base64(HMAC-SHA1(key, stringToSign))`. */
export function hmacSha1Base64(key: string, message: string): string {
  return createHmac('sha1', key).update(message).digest('base64')
}

/**
 * TC3 intermediate step: binary HMAC-SHA256.
 *
 * Returns bytes because the derivation chains three HMACs (`kDate` → `kService`
 * → `kSigning`) and each key must be the raw digest of the previous one.
 */
export function hmacSha256(key: string | Uint8Array, message: string): Uint8Array {
  return createHmac('sha256', key).update(message).digest()
}

/** `hex(SHA-256(message))`, the TC3 hash of the payload / canonical request. */
export function sha256Hex(message: string): string {
  return createHash('sha256').update(message).digest('hex')
}

/** Lowercase hex; used for the final TC3 signature. */
export function toHex(bytes: Uint8Array): string {
  let out = ''
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0')
  return out
}

/**
 * Aliyun's `SignatureNonce`: unique per request, no secrecy requirement.
 * A v4 UUID matches what the official SDKs send (and what the docs' sample
 * signature is built from).
 */
export function randomNonce(): string {
  return randomUUID()
}
