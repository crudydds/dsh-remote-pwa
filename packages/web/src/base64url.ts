/**
 * base64url helpers.
 *
 * WebCrypto, WebAuthn and the dsh-link wire format all use unpadded base64url.
 * Kept dependency-free so it also runs in Node tests.
 */

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize))
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

export function base64UrlToBytes(value: string): Uint8Array {
  const normalized = value.replaceAll('-', '+').replaceAll('_', '/')
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=')
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index)
  }
  return bytes
}

export function bufferToBase64Url(buffer: ArrayBuffer): string {
  return bytesToBase64Url(new Uint8Array(buffer))
}

/**
 * Copy a byte view into a plain `ArrayBuffer`.
 *
 * The DOM types want `BufferSource`; passing a fresh `ArrayBuffer` keeps the
 * WebAuthn option objects free of typed-array generic variance.
 */
export function bytesToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy.buffer
}

export function utf8Bytes(value: string): Uint8Array {
  return new TextEncoder().encode(value)
}
