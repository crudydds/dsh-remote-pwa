import { mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  CA_CERT_FILE_MODE,
  FileStateStore,
  STATE_DIR_MODE,
  STATE_FILE_MODE,
  certificateMatchesKey,
  stateStorePaths,
} from '../../src/ports/state-store.js'
import { CERT_A_PEM, CERT_B_PEM, KEY_A_PEM, KEY_B_PEM } from './cert-fixtures.js'

/**
 * Real filesystem assertions: the state directory is where the host token, the ACME
 * account key and the certificate private key live, so modes are part of the
 * contract (§5: directory 0700, files 0600). Every test uses a throwaway temp dir.
 */

const CERT_PEM = CERT_A_PEM
const KEY_PEM = KEY_A_PEM
const ACCOUNT_KEY_PEM = '-----BEGIN EC PRIVATE KEY-----\nMIIfake\n-----END EC PRIVATE KEY-----\n'

function permissions(mode: number): number {
  return mode & 0o777
}

let sandbox: string
let store: FileStateStore

beforeEach(async () => {
  sandbox = await mkdtemp(join(tmpdir(), 'dsh-link-state-'))
  store = new FileStateStore(join(sandbox, 'dsh-link'))
})

afterEach(async () => {
  await rm(sandbox, { recursive: true, force: true })
})

describe('FileStateStore', () => {
  it('creates the directory 0700 and every file 0600', async () => {
    await store.updateState({ state: 'bound' })
    await store.writeHostToken('device-token')
    await store.writeAccountKey(ACCOUNT_KEY_PEM)
    await store.writeCertificate(CERT_PEM, KEY_PEM)

    expect(permissions((await stat(store.paths.root)).mode)).toBe(STATE_DIR_MODE)
    expect(STATE_DIR_MODE).toBe(0o700)

    for (const file of [
      store.paths.stateFile,
      store.paths.hostTokenFile,
      store.paths.accountKeyFile,
      store.paths.certFile,
      store.paths.keyFile,
    ]) {
      expect(permissions((await stat(file)).mode), `${file} must be 0600`).toBe(STATE_FILE_MODE)
    }
    expect(STATE_FILE_MODE).toBe(0o600)

    // No temporary siblings survive an atomic write.
    const entries = await readdir(store.paths.root)
    expect(entries.filter((entry) => entry.endsWith('.tmp'))).toEqual([])
    expect(entries.sort()).toEqual([
      'acme-account-key.pem',
      'cert.pem',
      'host-token',
      'key.pem',
      'state.json',
    ])
  })

  it('round-trips state and keeps fields written by other components', async () => {
    await store.updateState({
      host: { hostId: 'host-1', subdomain: 'abc234', fqdn: 'abc234.dsh.example.test' },
    })
    await store.updateState({ state: 'ready' })
    await store.updateState({
      certificate: { notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2026-04-01T00:00:00.000Z' },
    })
    await store.updateState({ degradation: ['acme_error'] })

    const state = await store.readState()
    expect(state).not.toBeNull()
    expect(state?.state).toBe('ready')
    expect(state?.degradation).toEqual(['acme_error'])
    expect(state?.host?.hostId).toBe('host-1')
    expect(state?.certificate?.notAfter).toBe('2026-04-01T00:00:00.000Z')

    // Written as JSON, not as a binary blob.
    const raw = await readFile(store.paths.stateFile, 'utf8')
    expect(() => JSON.parse(raw) as unknown).not.toThrow()
  })

  it('returns null for a missing state file and reads a fresh pending state', async () => {
    expect(await store.readState()).toBeNull()
    expect(await store.readHostToken()).toBeNull()
    expect(await store.readAccountKey()).toBeNull()
    expect(await store.readCertificate()).toBeNull()
  })

  it('tolerates a corrupt state.json instead of throwing', async () => {
    await store.ensureRoot()
    await writeFile(store.paths.stateFile, '{ not json', 'utf8')
    expect(await store.readState()).toBeNull()

    // And a partially valid document is normalized, not rejected.
    await writeFile(
      store.paths.stateFile,
      JSON.stringify({ state: 'not-a-state', degradation: ['dns_error', 'bogus'] }),
      'utf8',
    )
    const state = await store.readState()
    expect(state?.state).toBe('unbound')
    expect(state?.degradation).toEqual(['dns_error'])
  })

  it('trims the host token, clears it, and keeps the file at 0600 when rewritten', async () => {
    await store.writeHostToken('  device-token\n')
    expect(await store.readHostToken()).toBe('device-token')

    await store.writeHostToken('device-token-2')
    expect(await store.readHostToken()).toBe('device-token-2')
    expect(permissions((await stat(store.paths.hostTokenFile)).mode)).toBe(0o600)

    await store.clearHostToken()
    expect(await store.readHostToken()).toBeNull()
    await expect(stat(store.paths.hostTokenFile)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('stores certificate and key as a pair', async () => {
    await store.writeCertificate(CERT_PEM, KEY_PEM)
    const pair = await store.readCertificate()
    expect(pair?.certPem).toContain('BEGIN CERTIFICATE')
    expect(pair?.keyPem).toContain('BEGIN EC PRIVATE KEY')

    // A missing key file means "no usable certificate", never a half pair.
    await rm(store.paths.keyFile)
    expect(await store.readCertificate()).toBeNull()
  })

  it('matches the certificate and key by public key fingerprint', () => {
    expect(certificateMatchesKey(CERT_A_PEM, KEY_A_PEM)).toBe(true)
    expect(certificateMatchesKey(CERT_B_PEM, KEY_B_PEM)).toBe(true)
    expect(certificateMatchesKey(CERT_A_PEM, KEY_B_PEM)).toBe(false)
    expect(certificateMatchesKey('garbage', KEY_A_PEM)).toBe(false)
    expect(certificateMatchesKey(CERT_A_PEM, 'garbage')).toBe(false)
  })

  it('reports a mismatched cert/key pair as missing (crash between the two writes)', async () => {
    await store.writeCertificate(CERT_A_PEM, KEY_A_PEM)
    expect(await store.readCertificate()).not.toBeNull()

    // Crash window: the *new* certificate landed, the old key was never replaced.
    // `writeCertificate` is a single logical unit, so the pair must read back as absent
    // (the orchestrator then reissues) instead of as a broken TLS endpoint.
    await store.writeCertificate(CERT_B_PEM, KEY_A_PEM)
    expect(await store.readCertificate()).toBeNull()

    // Once both halves are replaced the pair is usable again.
    await store.writeCertificate(CERT_B_PEM, KEY_B_PEM)
    const pair = await store.readCertificate()
    expect(pair?.certPem).toBe(CERT_B_PEM)
    expect(pair?.keyPem).toBe(KEY_B_PEM)
  })

  it('treats an unparseable certificate or key as no certificate', async () => {
    await store.writeCertificate('not a certificate', KEY_A_PEM)
    expect(await store.readCertificate()).toBeNull()

    await store.writeCertificate(CERT_A_PEM, 'not a key')
    expect(await store.readCertificate()).toBeNull()
  })

  it('exposes the absolute paths the DSH adapter needs for tls.certFile', () => {
    const paths = stateStorePaths('/home/user/.dsh/dsh-link')
    expect(paths.certFile).toBe('/home/user/.dsh/dsh-link/cert.pem')
    expect(paths.keyFile).toBe('/home/user/.dsh/dsh-link/key.pem')
    expect(paths.stateFile.endsWith('state.json')).toBe(true)
  })

  it('serializes concurrent updateState calls so no patch is lost', async () => {
    await Promise.all([
      store.updateState({ state: 'bound' }),
      store.updateState({ host: { hostId: 'h', subdomain: 'abc234', fqdn: 'a.example.test' } }),
      store.updateState({ degradation: ['dns_error'] }),
    ])

    const state = await store.readState()
    expect(state?.state).toBe('bound')
    expect(state?.host?.hostId).toBe('h')
    expect(state?.degradation).toEqual(['dns_error'])
  })
})

/* ------------------------------------------------------------------ *
 * Local CA files (§15.4): the certificate is public, the key is not
 * ------------------------------------------------------------------ */

describe('FileStateStore local CA (§15.4)', () => {
  const CA_PEM = CERT_A_PEM.trim()
  const CA_KEY_PEM = KEY_A_PEM.trim()

  it('writes ca.pem 0644 (public) and ca-key.pem 0600 (secret)', async () => {
    await store.writeCa(CA_PEM, CA_KEY_PEM)

    expect(permissions((await stat(store.paths.caFile)).mode)).toBe(CA_CERT_FILE_MODE)
    expect(CA_CERT_FILE_MODE).toBe(0o644)
    // The CA private key can mint a certificate for any host: owner-only, like every
    // other secret in the directory.
    expect(permissions((await stat(store.paths.caKeyFile)).mode)).toBe(STATE_FILE_MODE)
    expect(STATE_FILE_MODE).toBe(0o600)

    // Round-trips (the store trims the trailing newline).
    expect(await store.readCaPem()).toBe(CA_PEM)
    expect(await store.readCaKeyPem()).toBe(CA_KEY_PEM)

    // No temporary siblings survive the two atomic writes.
    const entries = await readdir(store.paths.root)
    expect(entries.filter((entry) => entry.endsWith('.tmp'))).toEqual([])
    expect(entries.sort()).toEqual(['ca-key.pem', 'ca.pem'])
  })

  it('returns null for a missing CA pair and keeps the existing modes on rewrite', async () => {
    expect(await store.readCaPem()).toBeNull()
    expect(await store.readCaKeyPem()).toBeNull()

    await store.writeCa(CA_PEM, CA_KEY_PEM)
    await store.writeCa(CA_PEM, CA_KEY_PEM)
    expect(permissions((await stat(store.paths.caKeyFile)).mode)).toBe(0o600)
    expect(permissions((await stat(store.paths.caFile)).mode)).toBe(0o644)
  })
})
