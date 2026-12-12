/**
 * Hashing and random-token helpers used by every secret-bearing use case.
 *
 * Rules (docs/CONTRACTS.md §2.1/§2.2): every secret the server stores is a
 * SHA-256 digest; the plaintext exists only in the response that created it.
 */

import { createHash, randomBytes as nodeRandomBytesSource } from 'node:crypto'

/** SHA-256 digest of a UTF-8 string, hex encoded. */
export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex')
}

/** SHA-256 digest of raw bytes, hex encoded. */
export function sha256Bytes(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

/** Default random source: Node's CSPRNG, 32 bytes per call. */
export const nodeRandomBytes = (length: number): Uint8Array =>
  new Uint8Array(nodeRandomBytesSource(length))

/** Constant-time string comparison, to avoid leaking digests through timing. */
export function timingSafeEqualStrings(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let mismatch = 0
  for (let index = 0; index < a.length; index += 1) {
    mismatch |= a.charCodeAt(index) ^ b.charCodeAt(index)
  }
  return mismatch === 0
}

/** Base64url encoding without padding. */
export function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url')
}

/** Base64url decoding; returns `null` when the input is not valid base64url. */
export function base64UrlDecode(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) return null
  try {
    return new Uint8Array(Buffer.from(value, 'base64url'))
  } catch {
    return null
  }
}

/**
 * A 256-bit random secret, base64url encoded (43 characters).
 *
 * Used for device tokens and host secrets.
 */
export function generateSecret(random: (length: number) => Uint8Array): string {
  return base64UrlEncode(random(32))
}
