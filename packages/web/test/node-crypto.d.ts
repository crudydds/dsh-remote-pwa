/**
 * Minimal ambient types for the Node built-ins used by the bootstrap tests.
 *
 * The web package ships to browsers and therefore has no Node type dependency
 * (`tsconfig.json` sets `"types": []`). The bootstrap compatibility test needs
 * Node's `crypto.publicEncrypt` (§16.3) to prove that the plugin's ciphertext
 * decrypts with the phone's WebCrypto path, so the handful of used APIs are
 * declared here instead of pulling in `@types/node`.
 */
declare module 'node:crypto' {
  export interface KeyObject {
    readonly type: string
  }

  export interface PublicKeyOptions {
    key: Uint8Array
    format: 'der' | 'pem'
    type: 'spki' | 'pkcs1'
  }

  export interface RsaOaepOptions {
    key: KeyObject
    oaepHash: string
    padding: number
  }

  export const constants: {
    readonly RSA_PKCS1_OAEP_PADDING: number
  }

  export function createPublicKey(options: PublicKeyOptions): KeyObject

  export function publicEncrypt(
    options: RsaOaepOptions,
    plaintext: Uint8Array,
  ): Uint8Array

  export const webcrypto: {
    readonly subtle: SubtleCrypto
  }
}
