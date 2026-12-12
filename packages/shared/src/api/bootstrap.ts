import { z } from 'zod'
import { DeviceIdSchema, IsoDateTimeSchema } from './common.js'

/**
 * Bootstrap token reuse + device public-key ciphertext relay, docs/CONTRACTS.md §16.
 *
 * The phone registers a dedicated RSA-OAEP-256 / 2048 public key and the plugin
 * encrypts the DSH launch token with it, uploading only the ciphertext. The server
 * stores nothing but public keys and ciphertext (§16.2).
 */

/** Device public key: RSA-OAEP-256 / 2048 SPKI, base64url (§16.1). */
const PublicKeySpkiB64urlSchema = z.string().min(64).max(2048)

/** POST /v1/devices/me/bootstrap-key — the session device registers its public key. */
export const BootstrapPublicKeyRequestSchema = z.object({
  publicKeySpkiB64url: PublicKeySpkiB64urlSchema,
})

export type BootstrapPublicKeyRequest = z.infer<typeof BootstrapPublicKeyRequestSchema>

/** GET /v1/hosts/{id}/bootstrap-keys — bound, unrevoked devices that registered keys. */
export const BootstrapKeysResponseSchema = z.object({
  keys: z.array(
    z.object({
      deviceId: DeviceIdSchema,
      publicKeySpkiB64url: PublicKeySpkiB64urlSchema,
    }),
  ),
})

export type BootstrapKeysResponse = z.infer<typeof BootstrapKeysResponseSchema>

/** PUT /v1/hosts/{id}/bootstrap — the plugin replaces the whole ciphertext batch. */
export const BootstrapPutRequestSchema = z.object({
  items: z
    .array(
      z.object({
        deviceId: DeviceIdSchema,
        /** RSA-OAEP ciphertext is always 256 bytes. */
        ciphertextB64url: z.string().min(64).max(8192),
      }),
    )
    .max(64),
})

export type BootstrapPutRequest = z.infer<typeof BootstrapPutRequestSchema>

/** GET /v1/hosts/{id}/bootstrap — the phone fetches its own ciphertext. */
export const BootstrapCiphertextResponseSchema = z.object({
  ciphertextB64url: z.string().min(64).max(8192),
  updatedAt: IsoDateTimeSchema,
})

export type BootstrapCiphertextResponse = z.infer<typeof BootstrapCiphertextResponseSchema>
