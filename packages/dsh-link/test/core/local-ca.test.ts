import { createHash } from 'node:crypto'
import forge from 'node-forge'
import { beforeAll, describe, expect, it } from 'vitest'
import {
  LOCALHOST_IPV6,
  LOCAL_CA_COMMON_NAME,
  LOCAL_CA_VALIDITY_DAYS,
  LOCAL_LEAF_VALIDITY_DAYS,
  LocalCertificateManager,
  SAN_TYPE_DNS,
  SAN_TYPE_IP,
  certificateCoversIp,
  certificateFingerprint,
  createCa,
  ensureCa,
  fingerprintOfPem,
  issueLeaf,
  shortFingerprint,
  subjectAltNames,
  type LocalCa,
  type LocalLeaf,
} from '../../src/core/local-ca.js'
import { FakeLogger, FakeRegistrationClient, MemoryStateStore } from './fakes.js'

/**
 * Local private CA, docs/CONTRACTS.md §15.4.
 *
 * The two behaviours that must never regress are locked as assertions here:
 *
 * 1. **The CA is never re-created** — a phone installs it once, so a second
 *    `ensureCa` must return byte-identical PEMs.
 * 2. **Every signature gets a fresh `forge.md.sha256.create()`** — reusing one digest
 *    instance produces an invalid second signature (`CERT_SIGNATURE_FAILURE` on a
 *    real TLS client). The digest-reuse test asserts that failure explicitly, so
 *    "simplifying" `signWithSha256` into a shared instance breaks a test, not a phone.
 */

const DAY_MS = 86_400_000
/** Pinned clock for the deterministic parts of the suite. */
const NOW = Date.UTC(2026, 0, 1)
const IPV6 = '2a01::1'
const NEXT_IPV6 = '2a01::2'
const FQDN = 'abcd12.dsh.example.test'
const HOST = { hostId: 'host-1', subdomain: 'abcd12', fqdn: FQDN }

/** `node-forge` throws plain error objects (not `Error`s) on a failed chain. */
function messageOf(error: unknown): string {
  if (typeof error === 'object' && error !== null) {
    const message = (error as { message?: unknown }).message
    if (typeof message === 'string') return message
  }
  return String(error)
}

/** Verify `certPem` against `caPem`; returns the failure text instead of throwing. */
function verifyWith(
  caPem: string,
  certPem: string,
  options: { validityCheckDate?: Date } = {},
): { ok: boolean; error: string | null } {
  // `verifyCertificateChain` defaults to the current time and *throws* on failure, so
  // an unparseable/expired/invalid chain never returns `false` — it aborts.
  const certificate = forge.pki.certificateFromPem(certPem)
  try {
    const ok = forge.pki.verifyCertificateChain(forge.pki.createCaStore([caPem]), [certificate], options)
    return { ok, error: null }
  } catch (error) {
    return { ok: false, error: messageOf(error) }
  }
}

describe('ensureCa (§15.4 本地 CA 复用)', () => {
  it('reuses the stored pair byte-for-byte and never re-signs it', async () => {
    const store = new MemoryStateStore()
    const logger = new FakeLogger()

    const first = await ensureCa({ store, logger, now: () => NOW })
    const second = await ensureCa({ store, logger, now: () => NOW })

    // Exactly one CA was ever written: a new one would silently invalidate every
    // phone that already installed the old certificate.
    expect(store.writes.filter((write) => write === 'ca')).toHaveLength(1)
    expect(second.certPem).toBe(first.certPem)
    expect(second.keyPem).toBe(first.keyPem)
    expect(fingerprintOfPem(second.certPem)).toBe(fingerprintOfPem(first.certPem))

    // §15.4: 10 years, and the CN the phone shows in its certificate list.
    const certificate = forge.pki.certificateFromPem(first.certPem)
    const days = (certificate.validity.notAfter.getTime() - certificate.validity.notBefore.getTime()) / DAY_MS
    expect(Math.round(days)).toBe(LOCAL_CA_VALIDITY_DAYS)
    expect(certificate.subject.getField('CN')?.value).toBe(LOCAL_CA_COMMON_NAME)
    // A CA certificate, not a server certificate.
    const basicConstraints = certificate.getExtension('basicConstraints') as { cA?: boolean } | undefined
    const keyUsage = certificate.getExtension('keyUsage') as { keyCertSign?: boolean } | undefined
    expect(basicConstraints?.cA).toBe(true)
    expect(keyUsage?.keyCertSign).toBe(true)
  })

  it('fails loudly instead of minting a new CA over a corrupt pair', async () => {
    const store = new MemoryStateStore()
    store.ca = { certPem: 'not a certificate', keyPem: 'not a key' }

    await expect(ensureCa({ store, now: () => NOW })).rejects.toThrow(/unreadable/)
    // Nothing was overwritten: the phone's installed certificate still matches the key.
    expect(store.writes).not.toContain('ca')
  })
})

describe('issueLeaf (§15.4 IP SAN 叶子证书)', () => {
  let ca: LocalCa
  let leaf: LocalLeaf

  beforeAll(async () => {
    const store = new MemoryStateStore()
    ca = await ensureCa({ store, now: () => NOW })
    leaf = issueLeaf({ ca, ipv6: IPV6, fqdn: FQDN, validityDays: LOCAL_LEAF_VALIDITY_DAYS, nowMs: NOW })
  })

  it('puts the IPv6, the loopback and the fqdn in the SANs', () => {
    const certificate = forge.pki.certificateFromPem(leaf.certPem)
    const altNames = subjectAltNames(certificate)

    expect(altNames).toContainEqual({ type: SAN_TYPE_IP, ip: IPV6 })
    expect(altNames).toContainEqual({ type: SAN_TYPE_IP, ip: LOCALHOST_IPV6 })
    expect(altNames).toContainEqual({ type: SAN_TYPE_DNS, value: FQDN })
    expect(certificateCoversIp(certificate, IPV6)).toBe(true)
    expect(certificateCoversIp(certificate, NEXT_IPV6)).toBe(false)

    // The raw extension, exactly as node-forge encodes it for the TLS handshake:
    // type 7 is an iPAddress SAN, type 2 a dNSName.
    const extension = certificate.getExtension('subjectAltName') as {
      altNames: Array<{ type: number; ip?: string; value?: string }>
    }
    expect(extension.altNames.map((altName) => altName.type)).toEqual([SAN_TYPE_IP, SAN_TYPE_IP, SAN_TYPE_DNS])
    expect(extension.altNames[0]?.ip).toBe(IPV6)
    expect(extension.altNames[1]?.ip).toBe('::1')
    expect(extension.altNames[2]?.value).toBe(FQDN)
  })

  it('is valid for 90 days and only for serverAuth', () => {
    const certificate = forge.pki.certificateFromPem(leaf.certPem)
    const days = (certificate.validity.notAfter.getTime() - certificate.validity.notBefore.getTime()) / DAY_MS
    expect(Math.round(days)).toBe(LOCAL_LEAF_VALIDITY_DAYS)
    expect(LOCAL_LEAF_VALIDITY_DAYS).toBe(90)
    expect(leaf.notAfter.getTime() - leaf.notBefore.getTime()).toBe(90 * DAY_MS)

    const extKeyUsage = certificate.getExtension('extKeyUsage') as { serverAuth?: boolean } | null
    expect(extKeyUsage?.serverAuth).toBe(true)
    // A leaf is not a CA: it must never be able to sign further certificates.
    const basicConstraints = certificate.getExtension('basicConstraints') as { cA?: boolean } | undefined
    expect(basicConstraints?.cA).toBe(false)
  })

  it('verifies against the CA store the phone installs', () => {
    // `verifyCertificateChain` checks the current time by default, so this leaf is
    // issued against the wall clock while the deterministic cases above pin `nowMs`.
    const current = issueLeaf({
      ca,
      ipv6: IPV6,
      fqdn: FQDN,
      validityDays: LOCAL_LEAF_VALIDITY_DAYS,
      nowMs: Date.now() - 1_000,
    })

    const trusted = verifyWith(ca.certPem, current.certPem)
    expect(trusted.error).toBeNull()
    expect(trusted.ok).toBe(true)

    // Without the local CA in the store the chain is untrusted — this is exactly the
    // error a phone shows before it installs `ca.pem`.
    const unrelatedCa = createCa({ nowMs: NOW, commonName: 'Unrelated CA' })
    const untrusted = verifyWith(unrelatedCa.certPem, current.certPem)
    expect(untrusted.ok).toBe(false)
    expect(untrusted.error).toMatch(/not trusted|signature/i)
  })

  it('regression: reusing one forge.md.sha256 instance invalidates the second signature', () => {
    // The correct pattern: `signWithSha256` creates a fresh digest per call.
    const first = issueLeaf({ ca, ipv6: IPV6, fqdn: FQDN, nowMs: NOW })
    const second = issueLeaf({ ca, ipv6: NEXT_IPV6, fqdn: FQDN, nowMs: NOW })
    const validity = { validityCheckDate: new Date(NOW + DAY_MS) }
    const freshFirst = verifyWith(ca.certPem, first.certPem, validity)
    const freshSecond = verifyWith(ca.certPem, second.certPem, validity)
    expect(freshFirst.error).toBeNull()
    expect(freshSecond.error).toBeNull()
    expect(freshFirst.ok).toBe(true)
    expect(freshSecond.ok).toBe(true)

    // The anti-pattern: one digest object for two signatures. `node-forge` keeps the
    // digest state between `update()` calls, so the second signature is invalid.
    const sharedDigest = forge.md.sha256.create()
    const signedWithSharedDigest = (serial: string): string => {
      const keys = forge.pki.rsa.generateKeyPair(1024)
      const certificate = forge.pki.createCertificate()
      certificate.publicKey = keys.publicKey
      certificate.serialNumber = serial
      certificate.validity.notBefore = new Date(NOW)
      certificate.validity.notAfter = new Date(NOW + LOCAL_LEAF_VALIDITY_DAYS * DAY_MS)
      certificate.setSubject([{ name: 'commonName', value: IPV6 }])
      certificate.setIssuer(ca.certificate.subject.attributes)
      certificate.setExtensions([
        { name: 'basicConstraints', cA: false, critical: true },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
        { name: 'extKeyUsage', serverAuth: true },
        { name: 'subjectAltName', altNames: [{ type: SAN_TYPE_IP, ip: IPV6 }] },
      ])
      certificate.sign(ca.privateKey, sharedDigest)
      return forge.pki.certificateToPem(certificate)
    }

    const reusedFirst = verifyWith(ca.certPem, signedWithSharedDigest('0000a1'), validity)
    const reusedSecond = verifyWith(ca.certPem, signedWithSharedDigest('0000a2'), validity)
    expect(reusedFirst.ok).toBe(true)
    // The assertion the module exists for: reuse must be observably broken.
    expect(reusedSecond.ok).toBe(false)
    expect(reusedSecond.error).toMatch(/signature is invalid/i)
  })
})

describe('LocalCertificateManager (§15.4 地址变化重签)', () => {
  it('keeps a valid leaf for the same IPv6 and re-issues it when the address changes', async () => {
    const store = new MemoryStateStore()
    await store.updateState({ host: HOST })
    const registration = new FakeRegistrationClient()
    const manager = new LocalCertificateManager({
      store,
      registration,
      logger: new FakeLogger(),
      now: () => NOW,
      validityDays: LOCAL_LEAF_VALIDITY_DAYS,
    })

    manager.setAppliedIpv6(IPV6)
    const first = await manager.ensureCertificateForHost()
    expect(first.renewed).toBe(true)
    expect(first.caPem).toContain('BEGIN CERTIFICATE')
    expect(store.certificate).not.toBeNull()
    expect(certificateCoversIp(forge.pki.certificateFromPem(store.certificate!.certPem), IPV6)).toBe(true)
    // §15.4: the CA travels with the report, so the phone can offer it for download.
    expect(registration.certificateReports.at(-1)?.caPem).toBe(first.caPem)

    // Same address, certificate still valid for 90 days → no re-sign at all.
    const second = await manager.ensureCertificateForHost()
    expect(second.renewed).toBe(false)
    expect(second.material.certPem).toBe(first.material.certPem)
    expect(store.writes.filter((write) => write === 'certificate')).toHaveLength(1)
    expect(store.writes.filter((write) => write === 'ca')).toHaveLength(1)

    // A new IPv6 must be in the leaf's SAN, otherwise the phone's TLS check fails.
    manager.setAppliedIpv6(NEXT_IPV6)
    const third = await manager.ensureCertificateForHost()
    expect(third.renewed).toBe(true)
    expect(third.material.certPem).not.toBe(first.material.certPem)
    expect(certificateCoversIp(forge.pki.certificateFromPem(store.certificate!.certPem), NEXT_IPV6)).toBe(true)
    expect(store.writes.filter((write) => write === 'certificate')).toHaveLength(2)

    // The card shows the CA that actually signed the leaf, not a freshly generated one.
    expect(await manager.caFingerprint()).toBe(fingerprintOfPem(store.ca!.certPem))
  })
})

describe('fingerprint helpers (§15.4 卡片显示)', () => {
  let caPem: string

  beforeAll(async () => {
    const ca = await ensureCa({ store: new MemoryStateStore(), now: () => NOW })
    caPem = ca.certPem
  })

  it('computes the SHA-256 fingerprint of the DER certificate, independently', () => {
    const der = Buffer.from(
      caPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''),
      'base64',
    )
    const expected = createHash('sha256')
      .update(der)
      .digest('hex')
      .toUpperCase()
      .replace(/(.{2})(?=.)/g, '$1:')

    expect(certificateFingerprint(forge.pki.certificateFromPem(caPem))).toBe(expected)
    expect(fingerprintOfPem(caPem)).toBe(shortFingerprint(expected))
    // Short form: eight colon-separated pairs, what a card row has room for.
    expect(shortFingerprint(expected).split(':')).toHaveLength(8)
    expect(shortFingerprint(expected)).toBe(expected.split(':').slice(0, 8).join(':'))
  })

  it('reports null for material that is not a certificate', () => {
    expect(fingerprintOfPem('not a certificate')).toBeNull()
    expect(fingerprintOfPem('')).toBeNull()
  })
})
