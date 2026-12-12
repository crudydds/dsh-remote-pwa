import type {
  CertificateInfo,
  Client as AcmeSdkClient,
  CryptoInterface,
  CryptoLegacyInterface,
} from 'acme-client'
import type {
  AcmeClient,
  CertMaterial,
  Clock,
  DnsChallengeWriter,
  ListenerConfig,
  Logger,
} from '@dsh-link/shared'
import type { RegistrationClient } from '../ports/registration-client.js'
import type { HostIdentity, StateStore } from '../ports/state-store.js'

/**
 * ACME orchestration (DNS-01), docs/ARCHITECTURE.md §1 / §3.C.3.
 *
 * The private key never leaves the machine: the plugin runs the ACME client itself
 * and only asks the registration service to publish the `_acme-challenge` TXT record
 * (through the `DnsChallengeWriter` port, which bridges to
 * `RegistrationClient.setAcmeChallenge` / `clearAcmeChallenge`). The service waits for
 * the authoritative nameservers, so `present()` resolving means "the TXT is live".
 *
 * `acme-client` (npm) is injected as a module value, exactly like `fetch` is injected
 * into the registration client, so the whole flow is testable without network access.
 * It is the only module in the plugin allowed to reference `acme-client`.
 */

/**
 * Subset of the `acme-client` module the plugin uses. The DSH adapter passes
 * `import * as acme from 'acme-client'`.
 */
export interface AcmeModule {
  readonly Client: typeof AcmeSdkClient
  readonly crypto: CryptoInterface
  readonly forge: CryptoLegacyInterface
}

/** Let's Encrypt production directory; overridable for staging / Pebble. */
export const DEFAULT_ACME_DIRECTORY_URL = 'https://acme-v02.api.letsencrypt.org/directory'

export const MILLIS_PER_DAY = 86_400_000

/**
 * Certificate revocation information (ARI, draft-ietf-acme-ari) is **not** supported:
 * the pinned `acme-client@5.4.0` exposes no `renewalInfo` endpoint. Renewal therefore
 * uses the standard path — the `renewBeforeDays` threshold from the plugin config
 * (§6, default 30 days) plus the ACME client's own bounded retries. If a later
 * `acme-client` adds ARI, only `HostCertificateManager.ensureCertificateForHost`
 * needs to change: consult the suggested window first and fall back to this check.
 */
export const ACME_ARI_SUPPORTED = false

/**
 * Should the certificate be renewed?
 *
 * Renew when fewer than `renewBeforeDays` remain. The boundary is strict: exactly
 * 30 days left with `renewBeforeDays = 30` does **not** renew yet (renewing one tick
 * early would burn an order on every poll). Unparseable dates renew.
 */
export function shouldRenew(
  notAfter: Date | string,
  nowMs: number,
  renewBeforeDays: number,
): boolean {
  const expiry = typeof notAfter === 'string' ? Date.parse(notAfter) : notAfter.getTime()
  if (!Number.isFinite(expiry)) return true
  return expiry - nowMs < renewBeforeDays * MILLIS_PER_DAY
}

export interface DnsChallengeWriterOptions {
  readonly registration: RegistrationClient
  readonly hostId: string
  readonly logger?: Logger
}

/**
 * `DnsChallengeWriter` over the registration service.
 *
 * `present()` resolves only once the service has written the TXT record **and** seen
 * it on the authoritative nameservers, which is what DNS-01 validation needs.
 * `cleanup()` is idempotent: the ACME client calls it after each authorization and
 * the orchestrator calls it again in a `finally`.
 */
export class RegistrationDnsChallengeWriter implements DnsChallengeWriter {
  readonly #registration: RegistrationClient
  readonly #hostId: string
  readonly #logger: Logger | undefined
  #presented = false

  constructor(options: DnsChallengeWriterOptions) {
    this.#registration = options.registration
    this.#hostId = options.hostId
    this.#logger = options.logger
  }

  get presented(): boolean {
    return this.#presented
  }

  async present(values: string[]): Promise<void> {
    const visible = await this.#registration.setAcmeChallenge(this.#hostId, values)
    this.#presented = true
    this.#logger?.info(
      `dsh-link: ACME TXT published via ${visible.nameservers.join(', ') || 'authoritative NS'}`,
    )
  }

  async cleanup(): Promise<void> {
    if (!this.#presented) return
    this.#presented = false
    await this.#registration.clearAcmeChallenge(this.#hostId)
    this.#logger?.debug('dsh-link: ACME TXT cleared')
  }
}

export function createDnsChallengeWriter(options: DnsChallengeWriterOptions): DnsChallengeWriter {
  return new RegistrationDnsChallengeWriter(options)
}

export interface CertificateManagerOptions {
  readonly acme: AcmeModule
  readonly store: StateStore
  readonly registration: RegistrationClient
  readonly clock: Clock
  readonly logger: Logger
  /** ACME directory URL; defaults to Let's Encrypt production. */
  readonly directoryUrl?: string
  /** Certificate. Default 30 (plugin config §6). */
  readonly renewBeforeDays?: number
  /** Contact address for the ACME account (optional). */
  readonly accountEmail?: string
  readonly termsOfServiceAgreed?: boolean
}

export interface CertificateOutcome {
  /** `true` when a new certificate was issued; `false` when the stored one is still valid. */
  readonly renewed: boolean
  readonly domain: string
  readonly material: CertMaterial
}

/**
 * Certificate manager: account key lifecycle, issuance and the renewal decision.
 *
 * Implements the shared `AcmeClient` port (`ensureCertificate`) and adds the
 * host-aware `ensureCertificateForHost`, which reads the domain from the persisted
 * host identity, decides whether renewal is due, persists `cert.pem` / `key.pem`
 * (0600, through the state store) and reports the dates to the service.
 */
export class HostCertificateManager implements AcmeClient {
  readonly #options: CertificateManagerOptions

  constructor(options: CertificateManagerOptions) {
    this.#options = options
  }

  /**
   * Issue a certificate for `domain` using `dns` for the DNS-01 challenge.
   * Persisting the result is the caller's job (`ensureCertificateForHost` does it).
   */
  async ensureCertificate(
    domain: string,
    dns: DnsChallengeWriter,
    options: { renewBeforeDays: number },
  ): Promise<CertMaterial> {
    const { acme, logger } = this.#options
    const accountKey = await this.#ensureAccountKey()
    const client = new acme.Client({
      directoryUrl: this.#options.directoryUrl ?? DEFAULT_ACME_DIRECTORY_URL,
      accountKey,
      backoffAttempts: 5,
      backoffMin: 2_000,
      backoffMax: 30_000,
    })

    const accountUrl = await this.#ensureAccount(client)
    logger.info(
      `dsh-link: ACME account ready (${accountUrl}), requesting ${domain} ` +
        `(renew before ${options.renewBeforeDays} days, ARI ${ACME_ARI_SUPPORTED ? 'on' : 'off'})`,
    )

    // The CSR key is the certificate key: it is generated locally and never leaves.
    const [keyPem, csr] = await acme.crypto.createCsr({ commonName: domain, altNames: [domain] })

    let certPem: string | null = null
    try {
      certPem = await client.auto({
        csr,
        termsOfServiceAgreed: this.#options.termsOfServiceAgreed ?? true,
        challengePriority: ['dns-01'],
        ...(this.#options.accountEmail === undefined
          ? {}
          : { email: this.#options.accountEmail }),
        challengeCreateFn: async (_authz, _challenge, keyAuthorization) => {
          // Resolves once the service has published the TXT record and it is visible.
          await dns.present([keyAuthorization])
        },
        challengeRemoveFn: async () => {
          await dns.cleanup()
        },
      })
    } finally {
      // `auto()` already removes the challenge after validation; this covers the
      // failure paths where it never got that far. `cleanup()` is idempotent.
      await dns.cleanup().catch((error: unknown) => {
        logger.warn('dsh-link: ACME TXT cleanup failed', error)
      })
    }

    if (certPem === null || certPem.trim() === '') {
      throw new Error(`dsh-link: ACME returned an empty certificate for ${domain}`)
    }

    const info = this.#readCertificateInfo(certPem)
    return {
      certPem,
      keyPem: keyPem.toString(),
      notBefore: info.notBefore,
      notAfter: info.notAfter,
    }
  }

  /**
   * Ensure the stored certificate for the bound host is present and not due for
   * renewal. When it is due (or unreadable), run the ACME flow, persist the new
   * `cert.pem` / `key.pem` and report the new validity window to the service.
   */
  async ensureCertificateForHost(): Promise<CertificateOutcome> {
    const { store, logger, clock } = this.#options
    const persisted = await store.readState()
    const identity: HostIdentity | null = persisted?.host ?? null
    if (identity === null) {
      throw new Error('dsh-link: host is not bound, no certificate can be issued')
    }

    const renewBeforeDays = this.#options.renewBeforeDays ?? 30
    const existing = await store.readCertificate()
    if (existing !== null) {
      const info = this.#safeReadCertificateInfo(existing.certPem)
      if (info !== null && !shouldRenew(info.notAfter, clock.now(), renewBeforeDays)) {
        const remainingDays = Math.floor(
          (info.notAfter.getTime() - clock.now()) / MILLIS_PER_DAY,
        )
        logger.debug(
          `dsh-link: certificate for ${identity.fqdn} valid for ${remainingDays} days, no renewal`,
        )
        return {
          renewed: false,
          domain: identity.fqdn,
          material: {
            certPem: existing.certPem,
            keyPem: existing.keyPem,
            notBefore: info.notBefore,
            notAfter: info.notAfter,
          },
        }
      }
      logger.info(
        `dsh-link: certificate for ${identity.fqdn} is due for renewal (< ${renewBeforeDays} days)`,
      )
    }

    const writer = createDnsChallengeWriter({
      registration: this.#options.registration,
      hostId: identity.hostId,
      ...(this.#options.logger === undefined ? {} : { logger: this.#options.logger }),
    })
    const material = await this.ensureCertificate(identity.fqdn, writer, { renewBeforeDays })

    await store.writeCertificate(material.certPem, material.keyPem)
    await store.updateState({
      certificate: {
        notBefore: material.notBefore.toISOString(),
        notAfter: material.notAfter.toISOString(),
      },
    })

    try {
      await this.#options.registration.reportCertificate(identity.hostId, {
        notBefore: material.notBefore.toISOString(),
        notAfter: material.notAfter.toISOString(),
      })
    } catch (error) {
      // Reported dates are informational for the phone list; a failure here must not
      // discard a freshly issued certificate.
      logger.warn('dsh-link: reporting certificate dates failed', error)
    }

    logger.info(
      `dsh-link: certificate for ${identity.fqdn} valid until ${material.notAfter.toISOString()}`,
    )
    return { renewed: true, domain: identity.fqdn, material }
  }

  /** Build the `ListenerConfig` rows values for a fresh certificate. */
  certificatePaths(): { certFile: string; keyFile: string } {
    return { certFile: this.#options.store.paths.certFile, keyFile: this.#options.store.paths.keyFile }
  }

  /** Convenience for the orchestrator: the listener config implied by a certificate. */
  listenerConfigFor(base: ListenerConfig): ListenerConfig {
    return { ...base, ...this.certificatePaths() }
  }

  async #ensureAccountKey(): Promise<string> {
    const { acme, store, logger } = this.#options
    const existing = await store.readAccountKey()
    if (existing !== null && existing.includes('PRIVATE KEY')) return existing

    logger.info('dsh-link: generating a new ECDSA P-256 ACME account key')
    const generated = await acme.crypto.createPrivateEcdsaKey('P-256')
    const pem = generated.toString()
    await store.writeAccountKey(pem)
    return pem
  }

  /**
   * Register (or fetch) the ACME account for the stored key.
   *
   * `createAccount` is idempotent for an existing key: the ACME server answers
   * `accountAlreadyExists` and the client keeps the existing account URL, so a
   * restart never re-registers. The URL is persisted for observability.
   */
  async #ensureAccount(client: AcmeSdkClient): Promise<string> {
    const { store } = this.#options
    await client.createAccount({
      termsOfServiceAgreed: this.#options.termsOfServiceAgreed ?? true,
      ...(this.#options.accountEmail === undefined
        ? {}
        : { contact: [`mailto:${this.#options.accountEmail}`] }),
    })
    const accountUrl = client.getAccountUrl()
    if (typeof accountUrl === 'string' && accountUrl !== '') {
      await store.updateState({ acmeAccountUrl: accountUrl })
    }
    return accountUrl ?? ''
  }

  #readCertificateInfo(certPem: string): CertificateInfo {
    const info = this.#safeReadCertificateInfo(certPem)
    if (info === null) throw new Error('dsh-link: issued certificate could not be parsed')
    return info
  }

  /** `crypto.readCertificateInfo` is synchronous; an unparseable PEM yields `null`. */
  #safeReadCertificateInfo(certPem: string): CertificateInfo | null {
    try {
      return this.#options.acme.crypto.readCertificateInfo(certPem)
    } catch {
      return null
    }
  }
}
