/**
 * Row shapes returned by the repositories.
 *
 * These mirror `docs/CONTRACTS.md` §3. Repositories translate driver values
 * (Date, Buffer, jsonb) into these plain shapes; the domain layer never parses
 * raw driver output.
 */

export type DeviceStatus = 'active' | 'revoked'

export interface InviteRow {
  id: string
  codeHash: string
  label: string | null
  expiresAt: string | null
  usedAt: string | null
  usedByDevice: string | null
  createdAt: string
}

export interface DeviceRow {
  id: string
  publicKeyJwk: unknown
  name: string
  platform: string
  status: DeviceStatus
  /** §16: RSA-OAEP-256 SPKI (base64url) for the launch-token relay. */
  bootstrapPublicKey: string | null
  createdAt: string
  lastSeenAt: string | null
}

/** One `{deviceId, publicKey}` entry the plugin encrypts the token for (§16.2). */
export interface DeviceBootstrapKeyRow {
  deviceId: string
  publicKeySpkiB64url: string
}

/** The stored launch-token ciphertext of one device on one host (§16.2). */
export interface DeviceBootstrapCiphertextRow {
  ciphertextB64url: string
  updatedAt: string
}

export interface PasskeyRow {
  id: string
  deviceId: string
  credentialId: string
  publicKey: Uint8Array<ArrayBufferLike>
  counter: number
  transports: string[]
  createdAt: string
}

export interface RecoveryCodeRow {
  id: string
  deviceId: string
  codeHash: string
  usedAt: string | null
}

export interface ChallengeRow {
  id: string
  deviceId: string
  challenge: string
  expiresAt: string
  usedAt: string | null
}

export interface SessionRow {
  id: string
  tokenHash: string
  deviceId: string
  stepupAt: string | null
  expiresAt: string
  createdAt: string
}

export interface HostRow {
  id: string
  subdomain: string
  fqdn: string
  tokenHash: string
  ipv6: string | null
  port: number | null
  lastSeenAt: string | null
  certNotBefore: string | null
  certNotAfter: string | null
  /** §15: local CA certificate (PEM) uploaded by the plugin, when any. */
  caPem: string | null
  probeStatus: unknown
  createdAt: string
  deletedAt: string | null
}

export type HostCodeStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'claimed'

export interface HostCodeRow {
  id: string
  codeHash: string
  hostSecretHash: string
  hostName: string | null
  status: HostCodeStatus
  deviceId: string | null
  hostId: string | null
  expiresAt: string
  sourceIp: string | null
  createdAt: string
}

export interface BindingRow {
  id: string
  deviceId: string
  hostId: string
  boundAt: string
  revokedAt: string | null
}

export interface AcmeChallengeRow {
  hostId: string
  value: string
  createdAt: string
}

export type AuditActorKind = 'device' | 'host' | 'admin' | 'system'

export interface AuditRow {
  id: number
  actorKind: AuditActorKind
  actorId: string | null
  hostId: string | null
  action: string
  detail: unknown
  sourceIp: string | null
  createdAt: string
}
