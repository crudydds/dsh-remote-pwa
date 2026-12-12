import type { Clock, DnsProvider } from '@dsh-link/shared'
import { AliyunDnsProvider, type AliyunDnsProviderOptions } from './aliyun.js'
import type { AuthoritativeQuerier } from './authoritative.js'
import { DnspodDnsProvider, type DnspodDnsProviderOptions } from './dnspod.js'
import { DnsProviderError } from './errors.js'
import { FakeDnsProvider, createFakeDnsProvider, type FakeDnsProviderOptions } from './fake.js'
import type { FetchLike } from './http.js'
import { normalizeFqdn } from './naming.js'
import { NullDnsProvider } from './none.js'
import type { TxtVisibility } from './wait.js'

/**
 * DNS adapter layer (docs/ARCHITECTURE.md §2): implements the `DnsProvider`
 * port from `@dsh-link/shared` and nothing else — no database, no business
 * rules, no HTTP routes.
 *
 * ```
 * createDnsProvider(env)  →  aliyun | dnspod | fake | none
 * ```
 *
 * `none` is the §15 mode: the host is reached by IPv6 directly, so the server
 * writes no DNS records and requires no provider credentials.
 */

export const DNS_PROVIDER_NAMES = ['aliyun', 'dnspod', 'fake', 'none'] as const
export type DnsProviderName = (typeof DNS_PROVIDER_NAMES)[number]

/** The slice of `process.env` this layer reads (docs/CONTRACTS.md §7). */
export interface DnsProviderEnv {
  DNS_PROVIDER?: string | undefined
  DSH_BASE_DOMAIN?: string | undefined
  ALIYUN_ACCESS_KEY_ID?: string | undefined
  ALIYUN_ACCESS_KEY_SECRET?: string | undefined
  ALIYUN_DNS_ENDPOINT?: string | undefined
  DNSPOD_SECRET_ID?: string | undefined
  DNSPOD_SECRET_KEY?: string | undefined
  DNSPOD_API_HOST?: string | undefined
  DNSPOD_API_ENDPOINT?: string | undefined
  DNSPOD_API_VERSION?: string | undefined
  DNSPOD_REGION?: string | undefined
}

export interface CreateDnsProviderOptions {
  /** HTTP transport; defaults to the runtime's global `fetch`. */
  fetch?: FetchLike
  clock?: Clock
  /** Authoritative-querier used by `waitForTxt`; defaults to the UDP/TCP one. */
  querier?: AuthoritativeQuerier
  /** Aliyun `SignatureNonce` source (inject for byte-exact request tests). */
  nonce?: () => string
  /** Options for the `fake` provider. */
  fake?: FakeDnsProviderOptions
  wait?: { initialDelayMs?: number; maxDelayMs?: number }
  /** TTL written on TXT records; defaults to each provider's floor. */
  txtTtl?: number
  /** Provider TTL floor override (e.g. a paid plan that allows TTL 60). */
  minTtl?: number
}

/** Parse `DNS_PROVIDER`; throws `invalid_request` for missing/unknown values. */
export function parseDnsProviderName(value: string | undefined): DnsProviderName {
  const normalized = (value ?? '').trim().toLowerCase()
  if (normalized.length === 0) {
    throw new DnsProviderError(
      'invalid_request',
      `DNS_PROVIDER is required (${DNS_PROVIDER_NAMES.join(' | ')})`,
    )
  }
  if (!(DNS_PROVIDER_NAMES as readonly string[]).includes(normalized)) {
    throw new DnsProviderError(
      'invalid_request',
      `unknown DNS_PROVIDER ${JSON.stringify(value)} (${DNS_PROVIDER_NAMES.join(' | ')})`,
    )
  }
  return normalized as DnsProviderName
}

function requireEnv(value: string | undefined, name: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new DnsProviderError('invalid_request', `${name} is required`)
  }
  return value.trim()
}

/**
 * Build the provider selected by `DNS_PROVIDER`.
 *
 * Deliberately explicit: an unset `DNS_PROVIDER` is an error rather than a
 * silent fallback to `fake`, because a server that thinks it is writing public
 * DNS while only mutating memory would hand out unreachable hostnames.
 */
export function createDnsProvider(
  env: DnsProviderEnv,
  options: CreateDnsProviderOptions = {},
): DnsProvider {
  const name = parseDnsProviderName(env.DNS_PROVIDER)

  if (name === 'fake') {
    return new FakeDnsProvider({ clock: options.clock, ...options.fake })
  }

  // §15: `none` needs neither a base domain nor credentials.
  if (name === 'none') {
    return new NullDnsProvider({ clock: options.clock })
  }

  const baseDomain = normalizeFqdn(requireEnv(env.DSH_BASE_DOMAIN, 'DSH_BASE_DOMAIN'))

  const shared = {
    baseDomain,
    fetch: options.fetch,
    clock: options.clock,
    querier: options.querier,
    wait: options.wait,
    txtTtl: options.txtTtl,
    minTtl: options.minTtl,
  }

  if (name === 'aliyun') {
    const aliyunOptions: AliyunDnsProviderOptions = {
      ...shared,
      accessKeyId: requireEnv(env.ALIYUN_ACCESS_KEY_ID, 'ALIYUN_ACCESS_KEY_ID'),
      accessKeySecret: requireEnv(env.ALIYUN_ACCESS_KEY_SECRET, 'ALIYUN_ACCESS_KEY_SECRET'),
      endpoint: env.ALIYUN_DNS_ENDPOINT,
      nonce: options.nonce,
    }
    return new AliyunDnsProvider(aliyunOptions)
  }

  const dnspodOptions: DnspodDnsProviderOptions = {
    ...shared,
    secretId: requireEnv(env.DNSPOD_SECRET_ID, 'DNSPOD_SECRET_ID'),
    secretKey: requireEnv(env.DNSPOD_SECRET_KEY, 'DNSPOD_SECRET_KEY'),
    host: env.DNSPOD_API_HOST,
    endpoint: env.DNSPOD_API_ENDPOINT,
    apiVersion: env.DNSPOD_API_VERSION,
    region: env.DNSPOD_REGION,
  }
  return new DnspodDnsProvider(dnspodOptions)
}

/** `DnsProvider` plus the ACME observation the routes need (see `wait.ts`). */
export interface DnsProviderReport {
  name: string
  waitForTxtReport(fqdn: string, values: string[], timeoutMs: number): Promise<TxtVisibility>
}

export { AliyunDnsProvider, DnspodDnsProvider, FakeDnsProvider, NullDnsProvider, createFakeDnsProvider }
export {
  signAliyunV1,
  mapAliyunErrorCode,
  ALIYUN_DNS_ENDPOINT,
  ALIYUN_DNS_API_VERSION,
  ALIYUN_MIN_TTL_SECONDS,
  type AliyunV1Signature,
} from './aliyun.js'
export {
  signTc3,
  mapDnspodErrorCode,
  DNSPOD_API_HOST,
  DNSPOD_API_VERSION,
  DNSPOD_MIN_TTL_SECONDS,
  DNSPOD_DEFAULT_RECORD_LINE,
  DNSPOD_TC3_ACTIONS,
  DNSPOD_TASK_ACTIONS,
  type DnspodActionNames,
  type Tc3Signature,
  type Tc3SignInput,
} from './dnspod.js'
export { DnsProviderError, isDnsProviderError, toDnsProviderError, type DnsProviderErrorCode } from './errors.js'
export { createSystemQuerier, type AuthoritativeQuerier, type TxtLookupResult } from './authoritative.js'
export {
  waitForTxt,
  waitForTxtVisible,
  inspectTxtVisibility,
  type TxtVisibility,
} from './wait.js'
export { systemClock, defaultFetch, type FetchLike, type HttpResponseLike } from './http.js'
export {
  splitFqdn,
  txtOwnerName,
  normalizeFqdn,
  ACME_CHALLENGE_PREFIX,
  type FqdnParts,
} from './naming.js'
export type { FakeDnsMethod, FakeDnsCall, FakeRecordSeed, FakeRecordSnapshot, FakeDnsProviderOptions } from './fake.js'
export type { AliyunDnsProviderOptions } from './aliyun.js'
export type { DnspodDnsProviderOptions, DnspodRecordLine } from './dnspod.js'
