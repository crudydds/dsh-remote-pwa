import { createHash, createPublicKey, X509Certificate, type KeyObject } from 'node:crypto'
import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import {
  DEGRADATION_REASONS,
  PluginStateSchema,
  type DegradationReason,
  type PluginState,
} from '@dsh-link/shared'

/**
 * State directory port, docs/CONTRACTS.md §5:
 *
 * ```
 * $DSH_HOME/dsh-link/            (directory 0700, files 0600)
 *   state.json
 *   host-token
 *   acme-account-key.pem
 *   cert.pem
 *   key.pem
 *   ca.pem            (§15.4, local CA certificate — public, 0644)
 *   ca-key.pem        (§15.4, local CA private key — 0600)
 * ```
 *
 * The core only sees this interface; the DSH adapter may point `root` at
 * `$DSH_HOME/dsh-link` and the tests use a throwaway temporary directory.
 */

/** Owner-only directory mode. */
export const STATE_DIR_MODE = 0o700

/** Owner-only file mode for every secret in the state directory. */
export const STATE_FILE_MODE = 0o600

/**
 * World-readable mode for the *public* CA certificate (`ca.pem`), §15.4.
 *
 * The CA certificate is not a secret — the phone downloads a copy of it — but it
 * must not be group/other-writable, so the only bits granted to anyone but the
 * owner are "read".
 */
export const CA_CERT_FILE_MODE = 0o644

/** Bumped when the on-disk shape changes. Readers are lenient about it. */
export const STATE_FILE_VERSION = 1

/** The host identity handed out by the registration service on first claim. */
export interface HostIdentity {
  readonly hostId: string
  readonly subdomain: string
  readonly fqdn: string
}

export interface PersistedCertificateInfo {
  readonly notBefore: string
  readonly notAfter: string
}

/**
 * Contents of `state.json`.
 *
 * The contract only names the file, not its shape, so it carries both the plugin
 * state machine state and the host identity: the state directory has no other file
 * for `hostId`/`subdomain`/`fqdn`.
 */
export interface PersistedPluginState {
  readonly version: number
  readonly state: PluginState
  readonly degradation: readonly DegradationReason[]
  readonly updatedAt: string
  readonly host: HostIdentity | null
  readonly acmeAccountUrl: string | null
  readonly certificate: PersistedCertificateInfo | null
}

/** Fields a caller may patch; `version` and `updatedAt` are managed by the store. */
export type PersistedPluginStatePatch = Partial<
  Omit<PersistedPluginState, 'version' | 'updatedAt'>
>

/** Absolute paths inside the state directory. */
export interface StateStorePaths {
  readonly root: string
  readonly stateFile: string
  readonly hostTokenFile: string
  readonly accountKeyFile: string
  readonly certFile: string
  readonly keyFile: string
  /** The local CA certificate (`ca.pem`), §15.4. */
  readonly caFile: string
  /** The local CA private key (`ca-key.pem`), §15.4. */
  readonly caKeyFile: string
}

export function stateStorePaths(root: string): StateStorePaths {
  return {
    root,
    stateFile: join(root, 'state.json'),
    hostTokenFile: join(root, 'host-token'),
    accountKeyFile: join(root, 'acme-account-key.pem'),
    certFile: join(root, 'cert.pem'),
    keyFile: join(root, 'key.pem'),
    caFile: join(root, 'ca.pem'),
    caKeyFile: join(root, 'ca-key.pem'),
  }
}

export function emptyPluginState(nowMs: number): PersistedPluginState {
  return {
    version: STATE_FILE_VERSION,
    state: 'unbound',
    degradation: [],
    updatedAt: new Date(nowMs).toISOString(),
    host: null,
    acmeAccountUrl: null,
    certificate: null,
  }
}

export interface StateStore {
  readonly paths: StateStorePaths
  /** Create the directory with mode 0700 if it does not exist yet. */
  ensureRoot(): Promise<void>
  readState(): Promise<PersistedPluginState | null>
  writeState(state: PersistedPluginState): Promise<void>
  /** Read-modify-write of `state.json`; concurrent patches are serialized. */
  updateState(patch: PersistedPluginStatePatch): Promise<PersistedPluginState>
  readHostToken(): Promise<string | null>
  writeHostToken(token: string): Promise<void>
  clearHostToken(): Promise<void>
  readAccountKey(): Promise<string | null>
  writeAccountKey(pem: string): Promise<void>
  /**
   * The stored certificate/key *pair*, or `null` when either file is missing,
   * unreadable, or does not belong to the other one. A mismatched pair is treated
   * exactly like a missing certificate: the orchestrator reissues through ACME.
   */
  readCertificate(): Promise<{ certPem: string; keyPem: string } | null>
  /**
   * Persist `cert.pem` and `key.pem` as one logical unit.
   *
   * Two files cannot be renamed into place in a single filesystem transaction, so
   * the guarantee is "a pair that reads back is consistent", not "a crash leaves no
   * trace": the key is written first, then the certificate, and `readCertificate()`
   * rejects any cert/key pair whose public keys do not match. A crash in between
   * therefore surfaces as "no certificate" (and triggers a reissue) instead of a
   * TLS endpoint that fails its handshake.
   */
  writeCertificate(certPem: string, keyPem: string): Promise<void>
  /**
   * The local CA certificate (`ca.pem`), or `null` when it does not exist.
   *
   * §15.4: the CA certificate is *public* material — the phone installs it — but it
   * is stored next to the CA private key, so a missing file simply means "no CA
   * yet" and never an error.
   */
  readCaPem(): Promise<string | null>
  /**
   * The local CA private key (`ca-key.pem`), or `null` when it does not exist.
   *
   * This is the most sensitive file in the state directory: it can mint a
   * certificate for any host, so it is written 0600 like every other secret.
   */
  readCaKeyPem(): Promise<string | null>
  /**
   * Persist the local CA (`ca.pem` / `ca-key.pem`), §15.4.
   *
   * The private key is written first and 0600; the certificate is written second
   * and 0644 (it is public material). The order matters: a crash in between
   * leaves "no CA certificate" (which makes `ensureCa` re-create the pair) rather
   * than a public certificate nobody can sign with.
   */
  writeCa(caPem: string, caKeyPem: string): Promise<void>
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function readHostIdentity(value: unknown): HostIdentity | null {
  if (!isRecord(value)) return null
  const { hostId, subdomain, fqdn } = value
  if (typeof hostId !== 'string' || hostId === '') return null
  if (typeof subdomain !== 'string' || subdomain === '') return null
  if (typeof fqdn !== 'string' || fqdn === '') return null
  return { hostId, subdomain, fqdn }
}

function readCertificateInfo(value: unknown): PersistedCertificateInfo | null {
  if (!isRecord(value)) return null
  const { notBefore, notAfter } = value
  if (typeof notBefore !== 'string' || typeof notAfter !== 'string') return null
  return { notBefore, notAfter }
}

/**
 * Normalize a decoded `state.json`. Corrupt or hand-edited files degrade to safe
 * defaults instead of throwing, so a broken state file can never brick the plugin.
 */
export function normalizePluginState(value: unknown, nowMs = Date.now()): PersistedPluginState {
  const fallback = emptyPluginState(nowMs)
  if (!isRecord(value)) return fallback

  const state = PluginStateSchema.safeParse(value.state)
  const degradation = Array.isArray(value.degradation)
    ? value.degradation.filter((reason): reason is DegradationReason =>
        (DEGRADATION_REASONS as readonly unknown[]).includes(reason),
      )
    : []

  return {
    version: typeof value.version === 'number' ? value.version : STATE_FILE_VERSION,
    state: state.success ? state.data : fallback.state,
    degradation,
    updatedAt: typeof value.updatedAt === 'string' ? value.updatedAt : fallback.updatedAt,
    host: readHostIdentity(value.host),
    acmeAccountUrl: typeof value.acmeAccountUrl === 'string' ? value.acmeAccountUrl : null,
    certificate: readCertificateInfo(value.certificate),
  }
}

function isErrnoCode(error: unknown, code: string): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === code
}

/**
 * File-backed state store.
 *
 * Every file is written through a `*.tmp` sibling and renamed into place, so a crash
 * mid-write cannot leave a truncated secret, and the mode is applied before the
 * rename so the final file never exists with wider permissions.
 */
export class FileStateStore implements StateStore {
  readonly paths: StateStorePaths
  #queue: Promise<unknown> = Promise.resolve()
  #written = 0

  constructor(root: string) {
    this.paths = stateStorePaths(root)
  }

  async ensureRoot(): Promise<void> {
    await mkdir(this.paths.root, { recursive: true, mode: STATE_DIR_MODE })
    await chmod(this.paths.root, STATE_DIR_MODE)
  }

  async readState(): Promise<PersistedPluginState | null> {
    const text = await this.#readOptional(this.paths.stateFile)
    if (text === null) return null
    try {
      return normalizePluginState(JSON.parse(text) as unknown)
    } catch {
      return null
    }
  }

  async writeState(state: PersistedPluginState): Promise<void> {
    const normalized: PersistedPluginState = {
      ...normalizePluginState(state),
      version: STATE_FILE_VERSION,
      state: state.state,
      degradation: [...state.degradation],
      updatedAt: state.updatedAt,
      host: state.host,
      acmeAccountUrl: state.acmeAccountUrl,
      certificate: state.certificate,
    }
    await this.#writeAtomic(this.paths.stateFile, `${JSON.stringify(normalized, null, 2)}\n`)
  }

  async updateState(patch: PersistedPluginStatePatch): Promise<PersistedPluginState> {
    return this.#serialize(async () => {
      const current = (await this.readState()) ?? emptyPluginState(Date.now())
      const next = normalizePluginState({
        ...current,
        ...patch,
        version: STATE_FILE_VERSION,
        updatedAt: new Date().toISOString(),
      })
      await this.writeState(next)
      return next
    })
  }

  async readHostToken(): Promise<string | null> {
    const text = await this.#readOptional(this.paths.hostTokenFile)
    const token = text?.trim() ?? ''
    return token === '' ? null : token
  }

  async writeHostToken(token: string): Promise<void> {
    await this.#writeAtomic(this.paths.hostTokenFile, `${token.trim()}\n`)
  }

  async clearHostToken(): Promise<void> {
    await rm(this.paths.hostTokenFile, { force: true })
  }

  async readAccountKey(): Promise<string | null> {
    const text = await this.#readOptional(this.paths.accountKeyFile)
    const pem = text?.trim() ?? ''
    return pem === '' ? null : pem
  }

  async writeAccountKey(pem: string): Promise<void> {
    await this.#writeAtomic(this.paths.accountKeyFile, ensureTrailingNewline(pem))
  }

  async readCertificate(): Promise<{ certPem: string; keyPem: string } | null> {
    const [certPem, keyPem] = await Promise.all([
      this.#readOptional(this.paths.certFile),
      this.#readOptional(this.paths.keyFile),
    ])
    if (certPem === null || keyPem === null) return null
    // A crash between the two writes can leave a new cert next to an old key (or the
    // reverse). Such a pair can never serve TLS, so report it as "no certificate".
    if (!certificateMatchesKey(certPem, keyPem)) return null
    return { certPem, keyPem }
  }

  async writeCertificate(certPem: string, keyPem: string): Promise<void> {
    await this.ensureRoot()
    // Key first: until the matching certificate lands, the pair on disk is either
    // "old cert + new key" or "no cert", both of which `readCertificate()` reports
    // as `null` (never as a usable-but-broken pair).
    await this.#writeAtomic(this.paths.keyFile, ensureTrailingNewline(keyPem))
    await this.#writeAtomic(this.paths.certFile, ensureTrailingNewline(certPem))
  }

  async readCaPem(): Promise<string | null> {
    const text = await this.#readOptional(this.paths.caFile)
    const pem = text?.trim() ?? ''
    return pem === '' ? null : pem
  }

  async readCaKeyPem(): Promise<string | null> {
    const text = await this.#readOptional(this.paths.caKeyFile)
    const pem = text?.trim() ?? ''
    return pem === '' ? null : pem
  }

  async writeCa(caPem: string, caKeyPem: string): Promise<void> {
    await this.ensureRoot()
    // The private key is the secret: 0600, written first.
    await this.#writeAtomic(this.paths.caKeyFile, ensureTrailingNewline(caKeyPem), STATE_FILE_MODE)
    // The certificate is public material (the phone installs it): 0644.
    await this.#writeAtomic(this.paths.caFile, ensureTrailingNewline(caPem), CA_CERT_FILE_MODE)
  }

  /** Run `fn` after every previously queued mutation of this store. */
  #serialize<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(fn, fn)
    this.#queue = run.then(
      () => undefined,
      () => undefined,
    )
    return run
  }

  async #readOptional(path: string): Promise<string | null> {
    try {
      return await readFile(path, 'utf8')
    } catch (error) {
      if (isErrnoCode(error, 'ENOENT')) return null
      throw error
    }
  }

  async #writeAtomic(path: string, contents: string, mode: number = STATE_FILE_MODE): Promise<void> {
    await this.ensureRoot()
    this.#written += 1
    const temporary = `${path}.${process.pid}.${this.#written}.tmp`
    try {
      await writeFile(temporary, contents, { mode })
      await chmod(temporary, mode)
      await rename(temporary, path)
      await chmod(path, mode)
    } catch (error) {
      await rm(temporary, { force: true })
      throw error
    }
  }
}

function ensureTrailingNewline(value: string): string {
  return value.endsWith('\n') ? value : `${value}\n`
}

function publicKeyFingerprint(key: KeyObject): string {
  return createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex')
}

/**
 * True when `keyPem` is the private key of the leaf certificate in `certPem`.
 *
 * Only public material is compared (the SHA-256 of the DER-encoded SPKI), so the
 * check does not depend on key type or on how the PEM is formatted. Anything that
 * `node:crypto` cannot parse counts as a mismatch — a corrupt key is never usable.
 */
export function certificateMatchesKey(certPem: string, keyPem: string): boolean {
  try {
    const certificate = new X509Certificate(certPem)
    const privateKey = createPublicKey(keyPem)
    return publicKeyFingerprint(certificate.publicKey) === publicKeyFingerprint(privateKey)
  } catch {
    return false
  }
}
