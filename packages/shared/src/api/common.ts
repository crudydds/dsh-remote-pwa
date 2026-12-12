import { z } from 'zod'
import {
  BASE32_ALPHABET,
  HOST_CODE_LENGTH,
  INVITE_CODE_LENGTH,
  SUBDOMAIN_LENGTH,
} from '../codes.js'
import { isGlobalUnicastIPv6, isValidIPv6 } from '../ipv6.js'

/**
 * Cross-cutting wire schemas.
 *
 * Convention from docs/CONTRACTS.md: timestamps are ISO-8601 UTC strings (`Z`),
 * ids are UUIDs, and every request/response body is validated with these schemas.
 */

/** ISO-8601 UTC timestamp. `z.iso.datetime()` rejects numeric offsets on purpose. */
export const IsoDateTimeSchema = z.iso.datetime()

export const UuidSchema = z.uuid()

export const DeviceIdSchema = UuidSchema
export const HostIdSchema = UuidSchema
export const BindingIdSchema = UuidSchema
export const InviteIdSchema = UuidSchema
export const PasskeyIdSchema = UuidSchema
export const HostCodeIdSchema = UuidSchema

export const PortSchema = z.number().int().min(1).max(65535)

/** Lowercase dot-separated DNS name (at least two labels, max 253 chars). */
export const FqdnSchema = z
  .string()
  .max(253)
  .regex(
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,
    'must be a lowercase fully qualified domain name',
  )

/** Any valid IPv6 address, in any RFC 4291 accepted notation. */
export const IPv6AddressSchema = z
  .string()
  .refine(isValidIPv6, 'must be a valid IPv6 address')

/**
 * A publishable IPv6 address: global unicast (`2000::/3`) and not a documentation
 * prefix. Loopback, link-local, ULA, multicast and unspecified are rejected.
 */
export const GlobalUnicastIPv6Schema = z
  .string()
  .refine(isGlobalUnicastIPv6, 'must be a global unicast IPv6 address')

const HOST_CODE_PATTERN = new RegExp(`^[${BASE32_ALPHABET}]{${HOST_CODE_LENGTH}}$`)
const INVITE_CODE_PATTERN = new RegExp(`^[${BASE32_ALPHABET}]{${INVITE_CODE_LENGTH}}$`)
const SUBDOMAIN_PATTERN = new RegExp(
  `^[${BASE32_ALPHABET.toLowerCase()}]{${SUBDOMAIN_LENGTH}}$`,
)

/** Canonical 8-symbol host code (uppercase, no separators). */
export const HostCodeSchema = z.string().regex(HOST_CODE_PATTERN, 'must be a canonical host code')

/** Canonical 26-symbol invite code (uppercase, no separators). */
export const InviteCodeSchema = z
  .string()
  .regex(INVITE_CODE_PATTERN, 'must be a canonical invite code')

/** Canonical 6-symbol lowercase subdomain label. */
export const SubdomainSchema = z
  .string()
  .regex(SUBDOMAIN_PATTERN, 'must be a canonical subdomain label')

/** Raw user input: canonicalization (case/separators/confusables) is done by the server. */
export const HostCodeInputSchema = z.string().min(1).max(64)
export const InviteCodeInputSchema = z.string().min(1).max(128)

/** 256-bit secrets (device tokens, host secrets) are opaque strings on the wire. */
export const SecretSchema = z.string().min(1)

/** Base64url without padding, as produced by `crypto.subtle` and WebAuthn clients. */
export const Base64UrlSchema = z.string().regex(/^[A-Za-z0-9_-]+$/)

/** A device signature challenge (256-bit random, opaque format). */
export const ChallengeSchema = z.string().min(1)

/** Request bodies for endpoints that take no body (`POST`/`DELETE` with `{}`). */
export const EmptyBodySchema = z.object({})

/** Responses with `204 No Content`. */
export const NoContentSchema = z.void()

export const HealthResponseSchema = z.object({
  ok: z.literal(true),
  version: z.string(),
})

export type HealthResponse = z.infer<typeof HealthResponseSchema>
