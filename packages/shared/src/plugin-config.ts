import { z } from 'zod'

/**
 * Plugin configuration (docs/CONTRACTS.md §6).
 *
 * The plugin reads these values from its DSH config entry; `server` is the only
 * required field. This schema is shared so the settings card, the core and the tests
 * agree on defaults and validation.
 */

export const DEFAULT_PORT = 3080
export const DEFAULT_INTERFACE = 'auto'
export const DEFAULT_ADDRESS_POLL_SEC = 60
export const DEFAULT_RENEW_BEFORE_DAYS = 30

/** §15: the plugin signs host certificates with a local private CA by default. */
export const CERT_MODES = ['local-ca', 'acme'] as const
export const DEFAULT_CERT_MODE = 'local-ca'

export type CertMode = (typeof CERT_MODES)[number]

export const PluginConfigSchema = z.object({
  /** Registration service root, e.g. `https://api.example.com`. */
  server: z.url(),
  /** Public listener port. */
  port: z.number().int().min(1).max(65535).default(DEFAULT_PORT),
  /** `auto` or an explicit interface name. */
  interface: z.string().min(1).default(DEFAULT_INTERFACE),
  /** How often the address monitor polls, in seconds. */
  addressPollSec: z.number().int().min(10).max(3600).default(DEFAULT_ADDRESS_POLL_SEC),
  /** Renew the certificate when fewer than this many days remain. */
  renewBeforeDays: z.number().int().min(1).max(90).default(DEFAULT_RENEW_BEFORE_DAYS),
  /**
   * §15: `local-ca` signs an IP-SAN certificate locally (default, no DNS
   * credentials); `acme` keeps the original DNS-01 path.
   */
  certMode: z.enum(CERT_MODES).default(DEFAULT_CERT_MODE),
})

/** Validated config (defaults filled in). */
export type PluginConfig = z.infer<typeof PluginConfigSchema>

/** Raw config as written in the DSH config file. */
export type PluginConfigInput = z.input<typeof PluginConfigSchema>
