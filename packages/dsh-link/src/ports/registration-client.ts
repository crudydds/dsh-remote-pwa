import type {
  AcmeChallengeSetResponse,
  ErrorCode,
  HostAddressUpdateResponse,
  HostBindingSummary,
  HostCodeCreateRequest,
  HostCodeCreateResponse,
  HostCodeTokenResponse,
  HostStatus,
  ProbeResult,
} from '@dsh-link/shared'

/**
 * Registration service client port (docs/CONTRACTS.md §2.2/§2.3).
 *
 * The core never builds URLs, never parses error bodies by hand: it talks to this
 * port and every implementation reports failures as `RegistrationError`. That keeps
 * the state machine free of transport concerns and makes the whole core testable
 * with an in-memory fake.
 *
 * The default HTTPS implementation (injected `fetch`) lives in
 * `src/core/registration.ts`; the DSH adapter may wrap it to add credentials.
 */

export type RegistrationErrorKind =
  /** The request never produced a response (DNS, TCP, TLS, fetch throw). */
  | 'network'
  /** The request exceeded `requestTimeoutMs`. */
  | 'timeout'
  /** A response arrived but did not match the contract schema. */
  | 'invalid_response'
  /** Non-2xx response that is not covered by a more specific kind. */
  | 'http'
  /** 429; `retryAfterMs` carries the honoured `Retry-After` value. */
  | 'rate_limited'
  /** 401 — the host token is missing or no longer valid. */
  | 'unauthorized'
  /** 403 — the host token is not allowed to do this. */
  | 'forbidden'
  /** 404 — the host is not known to the service (deleted or never registered). */
  | 'not_found'
  /** 410 — a host code expired, or the resource is gone for good. */
  | 'expired'

export interface RegistrationErrorInit {
  readonly kind: RegistrationErrorKind
  readonly message?: string
  readonly status?: number
  readonly code?: ErrorCode
  readonly retryAfterMs?: number
  readonly cause?: unknown
}

/**
 * Bounded, classified transport failure. Nothing in the core lets a raw fetch error
 * escape to the state machine: every failure is one of these kinds, so callers can
 * decide between "degrade and retry" and "the token is gone".
 */
export class RegistrationError extends Error {
  readonly kind: RegistrationErrorKind
  readonly status: number | undefined
  readonly code: ErrorCode | undefined
  readonly retryAfterMs: number | undefined

  constructor(init: RegistrationErrorInit) {
    super(init.message ?? `registration request failed (${init.kind})`, { cause: init.cause })
    this.name = 'RegistrationError'
    this.kind = init.kind
    this.status = init.status
    this.code = init.code
    this.retryAfterMs = init.retryAfterMs
  }

  /** True when retrying the same request can plausibly succeed. */
  get retryable(): boolean {
    return this.kind === 'network' || this.kind === 'timeout' || this.kind === 'rate_limited'
  }

  /** True when the stored host token must be discarded (the server rejected it). */
  get tokenRejected(): boolean {
    return this.kind === 'unauthorized' || this.kind === 'forbidden' || this.kind === 'not_found'
  }
}

export function isRegistrationError(value: unknown): value is RegistrationError {
  return value instanceof RegistrationError
}

export interface HostAddressReport {
  readonly ipv6: string
  readonly port: number
}

export interface CertificateReport {
  readonly notBefore: string
  readonly notAfter: string
  /**
   * The local CA certificate in PEM form, §15.4.
   *
   * Only present in `certMode=local-ca`: the phone downloads this file and
   * installs it as a root certificate. Absent in `certMode=acme`, where the public
   * chain is already trusted.
   */
  readonly caPem?: string
}

/** One phone's bootstrap public key (§16.1): RSA-OAEP-256 / 2048 SPKI, base64url. */
export interface BootstrapDeviceKey {
  readonly deviceId: string
  readonly publicKeySpkiB64url: string
}

/** One encrypted launch-token batch entry (§16.1). Always 256 bytes of ciphertext. */
export interface BootstrapCiphertextItem {
  readonly deviceId: string
  readonly ciphertextB64url: string
}

export interface RegistrationClient {
  /** `POST /v1/host-codes` — start the device authorization flow. */
  createHostCode(input?: HostCodeCreateRequest): Promise<HostCodeCreateResponse>
  /** `POST /v1/host-codes/{codeId}/token` — 202 pending, 200 claimed. */
  pollHostCodeToken(codeId: string, hostSecret: string): Promise<HostCodeTokenResponse>
  /** `PUT /v1/hosts/{id}/address` — write the AAAA record and report the host port. */
  updateAddress(hostId: string, report: HostAddressReport): Promise<HostAddressUpdateResponse>
  /** `PUT /v1/hosts/{id}/acme-challenge` — the service writes TXT and waits for the authoritative NS. */
  setAcmeChallenge(hostId: string, values: readonly string[]): Promise<AcmeChallengeSetResponse>
  /** `DELETE /v1/hosts/{id}/acme-challenge` — 204, idempotent. */
  clearAcmeChallenge(hostId: string): Promise<void>
  /** `PUT /v1/hosts/{id}/certificate` — 204. */
  reportCertificate(hostId: string, report: CertificateReport): Promise<void>
  /** `GET /v1/hosts/{id}/status` — heartbeat and certificate information. */
  getHostStatus(hostId: string): Promise<HostStatus>
  /** `GET /v1/hosts/{id}/bindings` — phone bindings for the settings card. */
  listBindings(hostId: string): Promise<HostBindingSummary[]>
  /** `POST /v1/hosts/{id}/probe` — server-side reachability probe. */
  probe(hostId: string): Promise<ProbeResult>
  /**
   * `GET /v1/hosts/{id}/bootstrap-keys` — bound, unrevoked phones that registered a
   * bootstrap public key, docs/CONTRACTS.md §16.2/§16.3.
   *
   * An empty array is a normal answer ("no phone to relay to"), not a failure.
   */
  getBootstrapKeys(hostId: string): Promise<BootstrapDeviceKey[]>
  /**
   * `PUT /v1/hosts/{id}/bootstrap` — replace the whole ciphertext batch for this
   * host, §16.2/§16.3. The service only ever receives ciphertext.
   */
  putBootstrapCiphertexts(
    hostId: string,
    items: readonly BootstrapCiphertextItem[],
  ): Promise<void>
}
