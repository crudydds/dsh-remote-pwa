import { constants, createPublicKey, publicEncrypt } from 'node:crypto'
import type { Logger } from '@dsh-link/shared'
import type {
  BootstrapCiphertextItem,
  BootstrapDeviceKey,
  RegistrationClient,
} from '../ports/registration-client.js'

/**
 * Encrypted launch-token relay, docs/CONTRACTS.md §16.3.
 *
 * The Host never sends the token anywhere in clear: it encrypts it once per
 * bound phone with that phone's RSA-OAEP-256 public key and uploads only the
 * ciphertext. The registration service stores public keys and ciphertext (§16.2);
 * only the phone's non-extractable private key can decrypt it.
 */

/** The registration calls this module needs (a `RegistrationClient` satisfies it). */
export type BootstrapRegistrationPort = Pick<
  RegistrationClient,
  'getBootstrapKeys' | 'putBootstrapCiphertexts'
>

/**
 * Encrypt the token for one phone, exactly as §16.3 specifies.
 *
 * `publicEncrypt` with `RSA_PKCS1_OAEP_PADDING` + `oaepHash: 'sha256'` is
 * byte-compatible with WebCrypto `RSA-OAEP` + `SHA-256`, which is what the phone
 * uses (`crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, ...)`). There is
 * no ephemeral key, no IV and no auth tag: the output is exactly one 256-byte
 * block for a 2048-bit key, base64url-encoded.
 *
 * @param token - the opaque DSH launch token (`?token=` value).
 * @param publicKeySpkiB64url - the phone's SPKI public key, base64url.
 * @returns the ciphertext as base64url.
 */
export function encryptTokenForDevice(token: string, publicKeySpkiB64url: string): string {
  // §16.3 gives DER SPKI bytes: a bare Buffer is read as PEM text and refused
  // ("DECODER routines::unsupported"), so parse it into a KeyObject first.
  const key = createPublicKey({
    key: Buffer.from(publicKeySpkiB64url, 'base64url'),
    format: 'der',
    type: 'spki',
  })
  return publicEncrypt(
    { key, oaepHash: 'sha256', padding: constants.RSA_PKCS1_OAEP_PADDING },
    Buffer.from(token, 'utf8'),
  ).toString('base64url')
}

/**
 * What happened to one relay attempt.
 *
 * - `reported` — ciphertext uploaded for at least one phone;
 * - `skipped` — no bound phone registered a public key (a normal state, §16.3:
 *   never a degradation, never a warning);
 * - `failed` — the service or the encryption failed; retried on the next token
 *   or address change, and it never affects certificates/addresses/registration.
 */
export type BootstrapReportOutcome = 'reported' | 'skipped' | 'failed'

export interface BootstrapReporterOptions {
  readonly registration: BootstrapRegistrationPort
  readonly logger: Logger
  /** Injected in tests; defaults to {@link encryptTokenForDevice}. */
  readonly encrypt?: (token: string, publicKeySpkiB64url: string) => string
}

/** Reports the launch token to every phone that registered a bootstrap key. */
export class BootstrapReporter {
  readonly #options: BootstrapReporterOptions

  constructor(options: BootstrapReporterOptions) {
    this.#options = options
  }

  /**
   * Run one relay attempt. Never throws: every failure is reported here, logged
   * once at `info` level and left for the next token/address change to retry.
   *
   * @param hostId - the bound host the phones are bound to.
   * @param token - the launch token; only its ciphertext ever leaves the process.
   */
  async report(hostId: string, token: string): Promise<BootstrapReportOutcome> {
    const { registration } = this.#options
    let keys: BootstrapDeviceKey[]
    try {
      keys = await registration.getBootstrapKeys(hostId)
    } catch (error) {
      this.#failure(error)
      return 'failed'
    }
    if (keys.length === 0) {
      // §16.3: silent skip — no phone asked for the token, nothing to relay.
      this.#options.logger.debug(
        'dsh-link: no bound phone registered a bootstrap key; skipping the launch-token relay',
      )
      return 'skipped'
    }
    // One broken public key must not break the relay for *every* phone: each
    // device is encrypted on its own, and a device that fails is skipped while
    // the others are still reported (§16.3).
    const encrypt = this.#options.encrypt ?? encryptTokenForDevice
    const items: BootstrapCiphertextItem[] = []
    let skippedDevices = 0
    for (const key of keys) {
      try {
        items.push({
          deviceId: key.deviceId,
          ciphertextB64url: encrypt(token, key.publicKeySpkiB64url),
        })
      } catch {
        skippedDevices += 1
      }
    }
    if (items.length === 0) {
      // Every device failed: nothing can be relayed, so the attempt failed.
      this.#options.logger.info(
        `dsh-link: relaying the launch token failed; skipped ${String(skippedDevices)} device(s); it will be retried on the next token or address change`,
      )
      return 'failed'
    }
    try {
      await registration.putBootstrapCiphertexts(hostId, items)
    } catch (error) {
      this.#failure(error)
      return 'failed'
    }
    // Only the counts are safe to log; the token, the keys and the ciphertext
    // are not (§16.3).
    if (skippedDevices > 0) {
      this.#options.logger.info(
        `dsh-link: relayed the launch token to ${items.length} bound phone(s); skipped ${String(skippedDevices)} device(s)`,
      )
    } else {
      this.#options.logger.info(
        `dsh-link: relayed the launch token to ${items.length} bound phone(s)`,
      )
    }
    return 'reported'
  }

  #failure(error: unknown): void {
    // Only the failure class is logged: a service error may quote a request URL,
    // and the relay itself is the one path that handles the token (§16.3).
    const kind = error instanceof Error ? error.name : typeof error
    this.#options.logger.info(
      `dsh-link: relaying the launch token failed (${kind}); it will be retried on the next token or address change`,
    )
  }
}
