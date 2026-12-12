import { createHash } from 'node:crypto'
import forge from 'node-forge'
import type { Logger } from '@dsh-link/shared'
import type { RegistrationClient } from '../ports/registration-client.js'
import type { HostIdentity, StateStore } from '../ports/state-store.js'
import { MILLIS_PER_DAY, shouldRenew, type CertificateOutcome } from './acme.js'

/**
 * Local private CA, docs/CONTRACTS.md §15.4.
 *
 * The host is reached directly at `https://[<ipv6>]:<port>/`, so no public DNS name
 * has to resolve and no ACME account is needed. Instead the host signs its own
 * leaf certificate with a **local private CA** whose certificate carries an
 * **IP SAN** for the current IPv6 address. The CA certificate is reported to the
 * registration service and downloaded by the phone, which installs it once.
 *
 * Two rules drive the whole module:
 *
 * 1. **The CA is never re-created.** A phone installs the CA certificate once; a
 *    new CA would silently invalidate every phone that already installed the old
 *    one. `ensureCa` therefore *reuses* an existing pair and only ever signs a new
 *    CA when neither file exists.
 * 2. **Every signature uses a fresh `forge.md.sha256.create()`.** Reusing one
 *    digest object across two signatures produces an invalid signature, and the
 *    TLS client then reports `CERT_SIGNATURE_FAILURE`. The digest is created at
 *    the single call site (`signWithSha256`) so the rule cannot be forgotten.
 *
 * The module is pure logic plus injected dependencies (`store`, `logger`, `now`),
 * so the whole flow runs under `vitest` without touching the network.
 */

/** `node-forge`'s X.509 helper. */
const { pki } = forge

/** The CA's common name; also the subject the phone sees when installing it. */
export const LOCAL_CA_COMMON_NAME = 'DSH Link Local CA'

/** The CA is valid for 10 years (§15.4). */
export const LOCAL_CA_VALIDITY_DAYS = 3650

/** The leaf certificate is valid for 90 days (§15.4). */
export const LOCAL_LEAF_VALIDITY_DAYS = 90

/** RSA key size for both the CA and the leaf. */
export const LOCAL_CA_KEY_BITS = 2048

/** The loopback address, added to every leaf so the host can check itself. */
export const LOCALHOST_IPV6 = '::1'

/** `subjectAltName` type numbers (`node-forge` uses raw ASN.1 type ids). */
export const SAN_TYPE_IP = 7
export const SAN_TYPE_DNS = 2

/**
 * Sign `certificate` with SHA-256.
 *
 * **The digest is created here and nowhere else.** `node-forge` keeps the digest
 * state between `update()` calls, so signing two certificates with the same
 * digest object yields an invalid second signature (`CERT_SIGNATURE_FAILURE` on
 * the TLS client). Every call to `sign()` must therefore get a fresh digest.
 */
function signWithSha256(certificate: forge.pki.Certificate, key: forge.pki.rsa.PrivateKey): void {
  certificate.sign(key, forge.md.sha256.create())
}

/** One parsed IP SAN entry. */
export interface IpSanEntry {
  readonly type: number
  readonly ip?: string
  readonly value?: string
}

/**
 * The subject alternative names of a certificate, in the order they were written.
 *
 * `node-forge` reports IP SANs as `{type: 7, ip}` and DNS SANs as `{type: 2, value}`;
 * both spellings are normalized here so callers never have to know the shape.
 */
export function subjectAltNames(certificate: forge.pki.Certificate): IpSanEntry[] {
  const extension = certificate.getExtension('subjectAltName') as
    | { altNames?: readonly { type?: number; ip?: string; value?: string }[] }
    | undefined
  if (extension === undefined || extension.altNames === undefined) return []
  return extension.altNames.map((altName) => {
    if (altName.type === SAN_TYPE_IP && typeof altName.ip === 'string') {
      return { type: SAN_TYPE_IP, ip: altName.ip }
    }
    if (altName.type === SAN_TYPE_DNS && typeof altName.value === 'string') {
      return { type: SAN_TYPE_DNS, value: altName.value }
    }
    return { type: altName.type ?? 0 }
  })
}

/** True when the certificate's IP SANs contain `ipv6` (literal comparison). */
export function certificateCoversIp(certificate: forge.pki.Certificate, ipv6: string): boolean {
  return subjectAltNames(certificate).some((altName) => altName.ip === ipv6)
}

/** A parsed CA: the certificate plus the private key that signs leaves. */
export interface LocalCa {
  readonly certPem: string
  readonly keyPem: string
  readonly certificate: forge.pki.Certificate
  readonly privateKey: forge.pki.rsa.PrivateKey
}

/** The leaf material a host serves, plus the CA that signed it. */
export interface LocalLeaf {
  readonly certPem: string
  readonly keyPem: string
  readonly caPem: string
  readonly notBefore: Date
  readonly notAfter: Date
}

/** A monotonic serial number; node-forge has none, but X.509 requires one. */
let serialCounter = 0

function nextSerialNumber(): string {
  serialCounter = (serialCounter + 1) % 0xffffff
  // A positive integer, never zero.
  //
  // **Never zero-pad.** A serial such as `000002` is written as the non-minimal DER
  // INTEGER `00 00 02`; `node-forge` drops the leading zero when the certificate is
  // parsed again, so the re-encoded `tbsCertificate` no longer matches the signature
  // and the phone rejects the handshake (`CERT_SIGNATURE_FAILURE`). A minimal hex
  // form ("2" → `02`) round-trips byte-for-byte.
  return serialCounter === 0 ? '1' : serialCounter.toString(16)
}

/** SHA-256 fingerprint of a DER certificate, hex, colon-separated. */
export function certificateFingerprint(certificate: forge.pki.Certificate): string {
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(certificate)).getBytes()
  const hex = createHash('sha256').update(Buffer.from(der, 'binary')).digest('hex')
  return hex.toUpperCase().replace(/(.{2})(?=.)/g, '$1:')
}

/**
 * Short, readable form of the CA fingerprint (first 8 hex pairs).
 *
 * The phone's certificate list shows the full fingerprint, but a card has room for
 * a prefix only — enough for the user to match the two.
 */
export function shortFingerprint(fingerprint: string): string {
  const parts = fingerprint.split(':').filter((part) => part !== '')
  return parts.slice(0, 8).join(':')
}

/**
 * The short fingerprint of a PEM certificate, or `null` when it cannot be parsed.
 *
 * This is the form the card shows (§15.4): the user compares it with the
 * certificate the phone asks to install.
 */
export function fingerprintOfPem(certPem: string): string | null {
  try {
    return shortFingerprint(certificateFingerprint(pki.certificateFromPem(certPem)))
  } catch {
    return null
  }
}

/** Create a fresh self-signed CA. */
export function createCa(options: { readonly nowMs: number; readonly commonName?: string }): LocalCa {
  const commonName = options.commonName ?? LOCAL_CA_COMMON_NAME
  const keys = pki.rsa.generateKeyPair(LOCAL_CA_KEY_BITS)
  const certificate = pki.createCertificate()

  certificate.publicKey = keys.publicKey
  certificate.serialNumber = nextSerialNumber()
  certificate.validity.notBefore = new Date(options.nowMs)
  certificate.validity.notAfter = new Date(options.nowMs + LOCAL_CA_VALIDITY_DAYS * MILLIS_PER_DAY)
  certificate.setSubject([{ name: 'commonName', value: commonName }])
  certificate.setIssuer(certificate.subject.attributes)
  certificate.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' },
  ])
  // A fresh digest — see `signWithSha256`.
  signWithSha256(certificate, keys.privateKey)

  return {
    certPem: pki.certificateToPem(certificate),
    keyPem: pki.privateKeyToPem(keys.privateKey),
    certificate,
    privateKey: keys.privateKey,
  }
}

/** Parse a stored CA certificate + private key. Throws when either is unusable. */
export function parseCa(certPem: string, keyPem: string): LocalCa {
  const certificate = pki.certificateFromPem(certPem)
  const privateKey = pki.privateKeyFromPem(keyPem) as forge.pki.rsa.PrivateKey
  return { certPem, keyPem, certificate, privateKey }
}

/** Options for {@link ensureCa}. */
export interface EnsureCaOptions {
  readonly store: StateStore
  readonly logger?: Logger
  /** Current time in milliseconds; injected so the tests are deterministic. */
  readonly now: () => number
}

/**
 * Load the local CA, creating it the first time.
 *
 * An existing CA is **reused as-is and never re-signed**: the phone installed it
 * once, and a new CA certificate would break every phone that already trusts it.
 */
export async function ensureCa(options: EnsureCaOptions): Promise<LocalCa> {
  const { store, logger } = options
  const existingCert = await store.readCaPem()
  const existingKey = await store.readCaKeyPem()

  if (existingCert !== null && existingKey !== null) {
    try {
      const ca = parseCa(existingCert, existingKey)
      logger?.debug('dsh-link: reusing the existing local CA (never re-signed)')
      return ca
    } catch (error) {
      // A corrupt pair cannot sign anything, but replacing it would invalidate the
      // phones that installed the old certificate. Fail loudly instead.
      throw new Error(
        'dsh-link: the stored local CA (ca.pem / ca-key.pem) is unreadable; ' +
          'delete it to create a new CA and reinstall the root certificate on the phone',
        { cause: error },
      )
    }
  }

  if (existingCert !== null || existingKey !== null) {
    throw new Error(
      'dsh-link: the local CA is incomplete (ca.pem or ca-key.pem is missing); ' +
        'delete both files to create a new CA and reinstall the root certificate on the phone',
    )
  }

  const ca = createCa({ nowMs: options.now() })
  await store.writeCa(ca.certPem, ca.keyPem)
  logger?.info(
    `dsh-link: created the local CA "${LOCAL_CA_COMMON_NAME}" ` +
      `(fingerprint ${shortFingerprint(certificateFingerprint(ca.certificate))})`,
  )
  return ca
}

/** Options for {@link issueLeaf}. */
export interface IssueLeafOptions {
  readonly ca: LocalCa
  /** The current public IPv6 address of the host. */
  readonly ipv6: string
  /** The stable display name; it is not resolvable, but it is a useful SAN. */
  readonly fqdn: string
  /** Leaf lifetime in days. Default {@link LOCAL_LEAF_VALIDITY_DAYS}. */
  readonly validityDays?: number
  /** Current time in milliseconds. */
  readonly nowMs: number
}

/**
 * Issue a leaf certificate for `ipv6`.
 *
 * The SAN list is the current IPv6 address, the loopback address (so the host can
 * check its own endpoint) and the FQDN (a display name — it need not resolve).
 */
export function issueLeaf(options: IssueLeafOptions): LocalLeaf {
  const { ca, ipv6, fqdn } = options
  const validityDays = options.validityDays ?? LOCAL_LEAF_VALIDITY_DAYS
  const notBefore = new Date(options.nowMs)
  const notAfter = new Date(options.nowMs + validityDays * MILLIS_PER_DAY)

  const keys = pki.rsa.generateKeyPair(LOCAL_CA_KEY_BITS)
  const certificate = pki.createCertificate()

  certificate.publicKey = keys.publicKey
  certificate.serialNumber = nextSerialNumber()
  certificate.validity.notBefore = notBefore
  certificate.validity.notAfter = notAfter
  certificate.setSubject([{ name: 'commonName', value: ipv6 }])
  certificate.setIssuer(ca.certificate.subject.attributes)
  certificate.setExtensions([
    { name: 'basicConstraints', cA: false, critical: true },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    { name: 'extKeyUsage', serverAuth: true },
    {
      name: 'subjectAltName',
      altNames: [
        { type: SAN_TYPE_IP, ip: ipv6 },
        { type: SAN_TYPE_IP, ip: LOCALHOST_IPV6 },
        { type: SAN_TYPE_DNS, value: fqdn },
      ],
    },
  ])
  // A fresh digest — see `signWithSha256`.
  signWithSha256(certificate, ca.privateKey)

  return {
    certPem: pki.certificateToPem(certificate),
    keyPem: pki.privateKeyToPem(keys.privateKey),
    caPem: ca.certPem,
    notBefore,
    notAfter,
  }
}

/** Read the validity window of a PEM certificate; throws when it cannot be parsed. */
export function readValidity(certPem: string): { notBefore: Date; notAfter: Date } {
  const certificate = pki.certificateFromPem(certPem)
  return { notBefore: certificate.validity.notBefore, notAfter: certificate.validity.notAfter }
}

/** The outcome of a local-CA issuance: like {@link CertificateOutcome}, plus the CA. */
export interface LocalCertificateOutcome extends CertificateOutcome {
  /** The CA certificate in PEM form — the phone installs this one. */
  readonly caPem: string
}

/** Options for {@link LocalCertificateManager}. */
export interface LocalCertificateManagerOptions {
  readonly store: StateStore
  readonly registration: RegistrationClient
  readonly logger: Logger
  /** Current time in milliseconds. */
  readonly now: () => number
  /** Renew the leaf when fewer than this many days remain. Default 30. */
  readonly renewBeforeDays?: number
  /** Leaf lifetime in days. Default 90. */
  readonly validityDays?: number
}

/** Why the manager decided to (re)issue the leaf. */
export type LocalReissueReason =
  /** No usable certificate was stored. */
  | 'missing'
  /** The stored certificate does not carry the current IPv6 as an IP SAN. */
  | 'address_changed'
  /** Fewer than `renewBeforeDays` days remain. */
  | 'expiring'

/**
 * The certificate manager for `certMode=local-ca`.
 *
 * Its shape mirrors `HostCertificateManager.ensureCertificateForHost()` so the
 * orchestrator can swap the implementations without changing the call site; it
 * additionally returns the CA certificate, which the phone needs to install.
 */
export class LocalCertificateManager {
  readonly #options: LocalCertificateManagerOptions

  constructor(options: LocalCertificateManagerOptions) {
    this.#options = options
  }

  /** The CA fingerprint the card shows (short, readable prefix). */
  async caFingerprint(): Promise<string | null> {
    const ca = await ensureCa({
      store: this.#options.store,
      ...(this.#options.logger === undefined ? {} : { logger: this.#options.logger }),
      now: this.#options.now,
    })
    return shortFingerprint(certificateFingerprint(ca.certificate))
  }

  /**
   * Ensure a valid leaf certificate exists for the current address.
   *
   * The leaf is re-issued when there is none, when the stored one does not cover
   * the current IPv6 (the address changed), or when it is close to expiry.
   */
  async ensureCertificateForHost(): Promise<LocalCertificateOutcome> {
    const { store, registration, logger, now } = this.#options
    const persisted = await store.readState()
    const identity: HostIdentity | null = persisted?.host ?? null
    if (identity === null) {
      throw new Error('dsh-link: host is not bound, no certificate can be issued')
    }

    const ca = await ensureCa({ store, logger, now })
    const renewBeforeDays = this.#options.renewBeforeDays ?? 30
    const ipv6 = this.#knownIpv6
    const existing = await store.readCertificate()

    if (existing !== null) {
      const reason = this.#reissueReason(existing.certPem, renewBeforeDays, now(), ipv6)
      if (reason === null) {
        const info = readValidity(existing.certPem)
        logger.debug(
          `dsh-link: local certificate for ${identity.fqdn} valid until ` +
            `${info.notAfter.toISOString()}, no reissue`,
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
          caPem: ca.certPem,
        }
      }
      logger.info(
        `dsh-link: re-issuing the local certificate for ${identity.fqdn} (${reason})`,
      )
    }

    // The address the leaf must cover: the applied listener address, else the
    // loopback address (the host has no public address yet).
    const leafIpv6 = ipv6 ?? LOCALHOST_IPV6
    const leaf = issueLeaf({
      ca,
      ipv6: leafIpv6,
      fqdn: identity.fqdn,
      ...(this.#options.validityDays === undefined
        ? {}
        : { validityDays: this.#options.validityDays }),
      nowMs: now(),
    })

    await store.writeCertificate(leaf.certPem, leaf.keyPem)
    await store.updateState({
      certificate: {
        notBefore: leaf.notBefore.toISOString(),
        notAfter: leaf.notAfter.toISOString(),
      },
    })

    try {
      await registration.reportCertificate(identity.hostId, {
        notBefore: leaf.notBefore.toISOString(),
        notAfter: leaf.notAfter.toISOString(),
        caPem: leaf.caPem,
      })
    } catch (error) {
      // The reported dates and the CA are informational for the phone list; a
      // failure here must not discard a freshly issued certificate.
      logger.warn('dsh-link: reporting the certificate failed', error)
    }

    logger.info(
      `dsh-link: local certificate for ${identity.fqdn} (IP SAN ${leafIpv6}) valid until ` +
        `${leaf.notAfter.toISOString()}`,
    )
    return {
      renewed: true,
      domain: identity.fqdn,
      material: {
        certPem: leaf.certPem,
        keyPem: leaf.keyPem,
        notBefore: leaf.notBefore,
        notAfter: leaf.notAfter,
      },
      caPem: leaf.caPem,
    }
  }

  /**
   * Why the stored certificate must be replaced, or `null` when it can be kept.
   *
   * The stored certificate is parsed with `pki.certificateFromPem` and its IP SAN
   * is compared with the current address — an address change is the reason a
   * reissue is due, and a stale certificate would break the phone's TLS session.
   */
  #reissueReason(
    certPem: string,
    renewBeforeDays: number,
    nowMs: number,
    ipv6: string | null,
  ): LocalReissueReason | null {
    let certificate: forge.pki.Certificate
    try {
      certificate = pki.certificateFromPem(certPem)
    } catch {
      return 'missing'
    }
    // An address change is only detectable when the address is known.
    if (ipv6 !== null && ipv6 !== '' && !certificateCoversIp(certificate, ipv6)) {
      return 'address_changed'
    }
    if (shouldRenew(certificate.validity.notAfter, nowMs, renewBeforeDays)) return 'expiring'
    return null
  }

  #knownIpv6: string | null = null

  /** Tell the manager which address the listener currently serves. */
  setAppliedIpv6(ipv6: string | null): void {
    this.#knownIpv6 = ipv6
  }
}
