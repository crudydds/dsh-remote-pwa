import {
  AcmeChallengeSetResponseSchema,
  BootstrapKeysResponseSchema,
  BootstrapPutRequestSchema,
  HostAddressUpdateResponseSchema,
  HostBindingsResponseSchema,
  HostCodeCreateRequestSchema,
  HostCodeCreateResponseSchema,
  HostCodeTokenResponseSchema,
  HostStatusSchema,
  ProbeResultSchema,
  type AcmeChallengeSetResponse,
  type Clock,
  type ErrorCode,
  type HostAddressUpdateResponse,
  type HostBindingSummary,
  type HostCodeCreateRequest,
  type HostCodeCreateResponse,
  type HostCodeTokenResponse,
  type HostStatus,
  type Logger,
  type ProbeResult,
} from '@dsh-link/shared'
import {
  RegistrationError,
  isRegistrationError,
  type BootstrapCiphertextItem,
  type BootstrapDeviceKey,
  type CertificateReport,
  type HostAddressReport,
  type RegistrationClient,
} from '../ports/registration-client.js'

/**
 * Default `RegistrationClient`: signed-fetch HTTP against the registration service
 * (docs/CONTRACTS.md §2.2 / §2.3).
 *
 * Every request is bounded:
 * - one attempt has a `requestTimeoutMs` budget (aborted through `AbortSignal`);
 * - transient failures are retried with exponential backoff (`maxAttempts`);
 * - `429` honours `Retry-After` and is retried inline as long as it stays under
 *   `maxRetryAfterMs`; those waits have their own budget (`MAX_RATE_LIMIT_RETRIES`)
 *   and do not consume `maxAttempts` (the address endpoint is 6/min);
 * - nothing that is not a `RegistrationError` ever leaves this module.
 */

/* ------------------------------------------------------------------ *
 * Minimal fetch surface (injected, so tests never touch the network)
 * ------------------------------------------------------------------ */

export interface FetchHeadersLike {
  get(name: string): string | null
}

export interface FetchResponseLike {
  readonly ok: boolean
  readonly status: number
  readonly headers?: FetchHeadersLike | undefined
  text(): Promise<string>
}

export interface FetchInitLike {
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly body?: string | undefined
  readonly signal?: AbortSignal | undefined
}

export type FetchLike = (url: string, init?: FetchInitLike) => Promise<FetchResponseLike>

/** Anything with a `parse(unknown): T` method — the `@dsh-link/shared` schemas. */
interface ResponseParser<T> {
  parse(value: unknown): T
}

export interface FetchRegistrationClientOptions {
  /** Registration service root, e.g. `https://api.example.com`. */
  readonly server: string
  readonly fetch: FetchLike
  readonly clock: Clock
  readonly logger?: Logger
  /** Host device token (bearer). Read lazily so a freshly claimed token is used. */
  readonly getDeviceToken?: () => string | null
  readonly clientVersion?: string
  /** Per-attempt timeout. Default 15 s. */
  readonly requestTimeoutMs?: number
  /** Attempts per request, including the first. Default 2. */
  readonly maxAttempts?: number
  /** First exponential backoff delay. Default 500 ms. */
  readonly retryBaseDelayMs?: number
  /** Longest `Retry-After` this client is willing to wait inline. Default 60 s. */
  readonly maxRetryAfterMs?: number
}

export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000
export const DEFAULT_MAX_ATTEMPTS = 2
export const DEFAULT_RETRY_BASE_DELAY_MS = 500
export const DEFAULT_MAX_RETRY_AFTER_MS = 60_000

/**
 * Inline `429` waits per request. Deliberately separate from `maxAttempts`: a
 * throttled request is not a failed transport attempt, so it must not eat the retry
 * budget of the (much more important) transient-failure path.
 */
export const MAX_RATE_LIMIT_RETRIES = 3

function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === 'AbortError'
}

function parseErrorCode(value: unknown): ErrorCode | undefined {
  if (typeof value !== 'object' || value === null) return undefined
  const error = (value as { error?: unknown }).error
  if (typeof error !== 'object' || error === null) return undefined
  const code = (error as { code?: unknown }).code
  return typeof code === 'string' ? (code as ErrorCode) : undefined
}

/**
 * `Retry-After` in milliseconds, relative to `nowMs`.
 * Accepts both forms of RFC 9110: delta-seconds and an HTTP date.
 */
export function parseRetryAfter(value: string | null, nowMs: number): number | undefined {
  if (value === null) return undefined
  const trimmed = value.trim()
  if (trimmed === '') return undefined
  if (/^\d+$/.test(trimmed)) return Number(trimmed) * 1000
  const date = Date.parse(trimmed)
  if (Number.isNaN(date)) return undefined
  return Math.max(0, date - nowMs)
}

export class HttpRegistrationClient implements RegistrationClient {
  readonly #server: string
  readonly #fetch: FetchLike
  readonly #clock: Clock
  readonly #logger: Logger | undefined
  readonly #getDeviceToken: (() => string | null) | undefined
  readonly #clientVersion: string | undefined
  readonly #requestTimeoutMs: number
  readonly #maxAttempts: number
  readonly #retryBaseDelayMs: number
  readonly #maxRetryAfterMs: number

  constructor(options: FetchRegistrationClientOptions) {
    this.#server = options.server.replace(/\/+$/, '')
    this.#fetch = options.fetch
    this.#clock = options.clock
    this.#logger = options.logger
    this.#getDeviceToken = options.getDeviceToken
    this.#clientVersion = options.clientVersion
    this.#requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS
    this.#maxAttempts = Math.max(1, options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS)
    this.#retryBaseDelayMs = options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS
    this.#maxRetryAfterMs = options.maxRetryAfterMs ?? DEFAULT_MAX_RETRY_AFTER_MS
  }

  async createHostCode(input: HostCodeCreateRequest = {}): Promise<HostCodeCreateResponse> {
    const request = HostCodeCreateRequestSchema.parse({
      hostName: input.hostName,
      clientVersion: input.clientVersion ?? this.#clientVersion,
    })
    return this.#request('POST', '/v1/host-codes', {
      body: request,
      schema: HostCodeCreateResponseSchema,
    })
  }

  async pollHostCodeToken(
    codeId: string,
    hostSecret: string,
  ): Promise<HostCodeTokenResponse> {
    return this.#request('POST', `/v1/host-codes/${encodeURIComponent(codeId)}/token`, {
      body: { hostSecret },
      schema: HostCodeTokenResponseSchema,
    })
  }

  async updateAddress(
    hostId: string,
    report: HostAddressReport,
  ): Promise<HostAddressUpdateResponse> {
    return this.#request('PUT', `/v1/hosts/${encodeURIComponent(hostId)}/address`, {
      body: { ipv6: report.ipv6, port: report.port },
      schema: HostAddressUpdateResponseSchema,
      authenticated: true,
    })
  }

  async setAcmeChallenge(
    hostId: string,
    values: readonly string[],
  ): Promise<AcmeChallengeSetResponse> {
    return this.#request('PUT', `/v1/hosts/${encodeURIComponent(hostId)}/acme-challenge`, {
      body: { values: [...values] },
      schema: AcmeChallengeSetResponseSchema,
      authenticated: true,
    })
  }

  async clearAcmeChallenge(hostId: string): Promise<void> {
    await this.#request('DELETE', `/v1/hosts/${encodeURIComponent(hostId)}/acme-challenge`, {
      schema: NO_CONTENT,
      authenticated: true,
    })
  }

  async reportCertificate(hostId: string, report: CertificateReport): Promise<void> {
    await this.#request('PUT', `/v1/hosts/${encodeURIComponent(hostId)}/certificate`, {
      // §15.4: the CA certificate is only sent when there is one (`certMode=local-ca`).
      body: {
        notBefore: report.notBefore,
        notAfter: report.notAfter,
        ...(report.caPem === undefined ? {} : { caPem: report.caPem }),
      },
      schema: NO_CONTENT,
      authenticated: true,
    })
  }

  async getHostStatus(hostId: string): Promise<HostStatus> {
    return this.#request('GET', `/v1/hosts/${encodeURIComponent(hostId)}/status`, {
      schema: HostStatusSchema,
      authenticated: true,
    })
  }

  async listBindings(hostId: string): Promise<HostBindingSummary[]> {
    const response = await this.#request(
      'GET',
      `/v1/hosts/${encodeURIComponent(hostId)}/bindings`,
      { schema: HostBindingsResponseSchema, authenticated: true },
    )
    return response.bindings
  }

  async probe(hostId: string): Promise<ProbeResult> {
    return this.#request('POST', `/v1/hosts/${encodeURIComponent(hostId)}/probe`, {
      schema: ProbeResultSchema,
      authenticated: true,
    })
  }

  async getBootstrapKeys(hostId: string): Promise<BootstrapDeviceKey[]> {
    const response = await this.#request(
      'GET',
      `/v1/hosts/${encodeURIComponent(hostId)}/bootstrap-keys`,
      { schema: BootstrapKeysResponseSchema, authenticated: true },
    )
    return response.keys.map((key) => ({
      deviceId: key.deviceId,
      publicKeySpkiB64url: key.publicKeySpkiB64url,
    }))
  }

  async putBootstrapCiphertexts(
    hostId: string,
    items: readonly BootstrapCiphertextItem[],
  ): Promise<void> {
    // §16.2: the whole batch replaces the previous one; the body is ciphertext only.
    const body = BootstrapPutRequestSchema.parse({
      items: items.map((item) => ({
        deviceId: item.deviceId,
        ciphertextB64url: item.ciphertextB64url,
      })),
    })
    await this.#request('PUT', `/v1/hosts/${encodeURIComponent(hostId)}/bootstrap`, {
      body,
      schema: NO_CONTENT,
      authenticated: true,
    })
  }

  /* ---------------------------------------------------------------- *
   * Transport
   * ---------------------------------------------------------------- */

  async #request<T>(
    method: string,
    path: string,
    options: {
      readonly body?: unknown
      readonly schema: ResponseParser<T>
      readonly authenticated?: boolean
    },
  ): Promise<T> {
    const url = `${this.#server}${path}`
    const authenticated = options.authenticated === true
    const token = authenticated ? (this.#getDeviceToken?.() ?? null) : null
    if (authenticated && token === null) {
      throw new RegistrationError({
        kind: 'unauthorized',
        message: `dsh-link: no host token for ${method} ${path}`,
      })
    }

    let attempt = 0
    let rateLimitWaits = 0
    for (;;) {
      try {
        return await this.#attempt<T>(method, url, {
          ...(options.body === undefined ? {} : { body: options.body }),
          schema: options.schema,
          ...(token === null ? {} : { token }),
        })
      } catch (error) {
        const failure = toRegistrationError(error)
        const mayWaitForRateLimit =
          failure.kind === 'rate_limited' &&
          failure.retryAfterMs !== undefined &&
          failure.retryAfterMs <= this.#maxRetryAfterMs
        // §5 / §10.5: a throttled request waits inline without spending the transport
        // attempt budget, but it gets its own small budget (`MAX_RATE_LIMIT_RETRIES`)
        // so a permanently throttled endpoint still fails instead of looping forever.
        if (mayWaitForRateLimit) {
          if (rateLimitWaits >= MAX_RATE_LIMIT_RETRIES) {
            this.#logger?.debug(
              `dsh-link: ${method} ${path} still rate limited after ${rateLimitWaits} wait(s)`,
            )
            throw failure
          }
          rateLimitWaits += 1
          this.#logger?.warn(
            `dsh-link: ${method} ${path} rate limited, waiting ${failure.retryAfterMs} ms ` +
              `(${rateLimitWaits}/${MAX_RATE_LIMIT_RETRIES})`,
          )
          await this.#clock.sleep(failure.retryAfterMs ?? 0)
          continue
        }
        // Only a real transport attempt consumes the retry budget.
        attempt += 1
        if (!failure.retryable || attempt >= this.#maxAttempts) {
          this.#logger?.debug(`dsh-link: ${method} ${path} failed (${failure.kind})`)
          throw failure
        }
        const delayMs = this.#retryBaseDelayMs * 2 ** (attempt - 1)
        this.#logger?.debug(
          `dsh-link: ${method} ${path} ${failure.kind}, retrying in ${delayMs} ms`,
        )
        await this.#clock.sleep(delayMs)
      }
    }
  }

  async #attempt<T>(
    method: string,
    url: string,
    options: {
      readonly body?: unknown
      readonly schema: ResponseParser<T>
      readonly token?: string
    },
  ): Promise<T> {
    const headers: Record<string, string> = { accept: 'application/json' }
    if (options.body !== undefined) headers['content-type'] = 'application/json'
    if (options.token !== undefined) headers.authorization = `Bearer ${options.token}`

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.#requestTimeoutMs)
    try {
      const response = await this.#fetch(url, {
        method,
        headers,
        ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
        signal: controller.signal,
      })
      const text = await response.text()

      if (response.status === 429) {
        throw new RegistrationError({
          kind: 'rate_limited',
          status: 429,
          retryAfterMs: parseRetryAfter(response.headers?.get('retry-after') ?? null, this.#clock.now()),
          message: `dsh-link: ${method} ${url} rate limited`,
        })
      }
      if (!response.ok) throw httpError(response.status, text, method, url)
      if (text.trim() === '') return options.schema.parse(undefined)

      let payload: unknown
      try {
        payload = JSON.parse(text) as unknown
      } catch {
        throw new RegistrationError({
          kind: 'invalid_response',
          status: response.status,
          message: `dsh-link: ${method} ${url} returned non-JSON body`,
        })
      }
      try {
        return options.schema.parse(payload)
      } catch (error) {
        throw new RegistrationError({
          kind: 'invalid_response',
          status: response.status,
          message: `dsh-link: ${method} ${url} response does not match the contract`,
          cause: error,
        })
      }
    } catch (error) {
      if (isRegistrationError(error)) throw error
      if (isAbortError(error)) {
        throw new RegistrationError({
          kind: 'timeout',
          message: `dsh-link: ${method} ${url} timed out after ${this.#requestTimeoutMs} ms`,
          cause: error,
        })
      }
      throw new RegistrationError({
        kind: 'network',
        message: error instanceof Error ? error.message : `dsh-link: ${method} ${url} failed`,
        cause: error,
      })
    } finally {
      clearTimeout(timer)
    }
  }
}

const NO_CONTENT: ResponseParser<void> = {
  parse(value: unknown): void {
    if (value === undefined || value === null) return
    throw new Error('expected an empty response body')
  },
}

function httpError(status: number, text: string, method: string, url: string): RegistrationError {
  let code: ErrorCode | undefined
  try {
    code = parseErrorCode(JSON.parse(text) as unknown)
  } catch {
    code = undefined
  }
  const message = `dsh-link: ${method} ${url} returned ${status}${code === undefined ? '' : ` (${code})`}`
  if (status === 401) return new RegistrationError({ kind: 'unauthorized', status, code, message })
  if (status === 403) return new RegistrationError({ kind: 'forbidden', status, code, message })
  if (status === 404) return new RegistrationError({ kind: 'not_found', status, code, message })
  if (status === 410) return new RegistrationError({ kind: 'expired', status, code, message })
  return new RegistrationError({ kind: 'http', status, code, message })
}

function toRegistrationError(error: unknown): RegistrationError {
  if (isRegistrationError(error)) return error
  if (isAbortError(error)) return new RegistrationError({ kind: 'timeout', cause: error })
  return new RegistrationError({
    kind: 'network',
    message: error instanceof Error ? error.message : 'registration request failed',
    cause: error,
  })
}

/** Default `RegistrationClient` over an injected `fetch`. */
export function createRegistrationClient(
  options: FetchRegistrationClientOptions,
): RegistrationClient {
  return new HttpRegistrationClient(options)
}

/* ------------------------------------------------------------------ *
 * Host code polling (docs/CONTRACTS.md §5: 2 s, ×1.5, 10 s cap)
 * ------------------------------------------------------------------ */

export const HOST_CODE_POLL_INITIAL_MS = 2_000
export const HOST_CODE_POLL_FACTOR = 1.5
export const HOST_CODE_POLL_MAX_MS = 10_000

/** Next polling delay: 2 s → 3 s → 4.5 s → 6.75 s → 10 s (capped). */
export function nextHostCodePollDelay(
  currentMs: number,
  maxMs = HOST_CODE_POLL_MAX_MS,
  factor = HOST_CODE_POLL_FACTOR,
): number {
  return Math.min(Math.round(currentMs * factor), maxMs)
}

export interface HostCodeClaim {
  readonly hostId: string
  readonly subdomain: string
  readonly fqdn: string
  readonly deviceToken: string
}

export interface PollHostCodeClaimOptions {
  readonly client: RegistrationClient
  readonly codeId: string
  readonly hostSecret: string
  /** `expiresAt` from `POST /v1/host-codes` (ISO-8601). */
  readonly expiresAt: string
  readonly clock: Clock
  readonly logger?: Logger
  readonly signal?: AbortSignal
  readonly initialDelayMs?: number
  readonly maxDelayMs?: number
}

/**
 * Poll the host code until the phone approves it.
 *
 * Stops with `RegistrationError('expired')` as soon as the code's `expiresAt` has
 * passed (checked before every poll, so a 5 minute code never polls past its life),
 * and with `forbidden`/`expired` when the service reports denial or expiry.
 */
export async function pollHostCodeClaim(
  options: PollHostCodeClaimOptions,
): Promise<HostCodeClaim> {
  const expiresAtMs = Date.parse(options.expiresAt)
  const maxDelayMs = options.maxDelayMs ?? HOST_CODE_POLL_MAX_MS
  let delayMs = options.initialDelayMs ?? HOST_CODE_POLL_INITIAL_MS
  let attempt = 0

  for (;;) {
    if (options.signal?.aborted === true) {
      throw new RegistrationError({ kind: 'expired', message: 'dsh-link: host code polling aborted' })
    }
    if (!Number.isNaN(expiresAtMs) && options.clock.now() >= expiresAtMs) {
      throw new RegistrationError({
        kind: 'expired',
        message: `dsh-link: host code expired at ${options.expiresAt}`,
      })
    }

    await options.clock.sleep(delayMs, options.signal)
    attempt += 1

    // The sleep may have crossed the expiry boundary; do not poll a dead code.
    if (!Number.isNaN(expiresAtMs) && options.clock.now() >= expiresAtMs) {
      throw new RegistrationError({
        kind: 'expired',
        message: `dsh-link: host code expired at ${options.expiresAt}`,
      })
    }

    const response = await options.client.pollHostCodeToken(options.codeId, options.hostSecret)
    if ('deviceToken' in response) {
      options.logger?.info(`dsh-link: host code claimed after ${attempt} poll(s)`)
      return {
        hostId: response.hostId,
        subdomain: response.subdomain,
        fqdn: response.fqdn,
        deviceToken: response.deviceToken,
      }
    }
    delayMs = nextHostCodePollDelay(delayMs, maxDelayMs)
  }
}

/* ------------------------------------------------------------------ *
 * Heartbeat backoff (1 s → 2 s → … → 5 min cap)
 * ------------------------------------------------------------------ */

export const HEARTBEAT_INITIAL_MS = 1_000
export const HEARTBEAT_MAX_MS = 300_000

/** Double the current delay, capped at 5 minutes. */
export function nextHeartbeatDelay(currentMs: number, maxMs = HEARTBEAT_MAX_MS): number {
  return Math.min(currentMs * 2, maxMs)
}

/** Backoff sequence for `failures` consecutive failures: 1 s, 2 s, 4 s, …, 300 s. */
export function heartbeatDelayForFailures(
  failures: number,
  initialMs = HEARTBEAT_INITIAL_MS,
  maxMs = HEARTBEAT_MAX_MS,
): number {
  let delay = initialMs
  for (let i = 1; i < failures; i += 1) delay = nextHeartbeatDelay(delay, maxMs)
  return delay
}

export interface HeartbeatOptions {
  readonly client: RegistrationClient
  readonly clock: Clock
  /** `null` while the host is unbound: no request is made and no backoff is applied. */
  readonly hostId: () => string | null
  readonly logger?: Logger
  readonly onStatus?: (status: HostStatus) => void | Promise<void>
  readonly initialDelayMs?: number
  readonly maxDelayMs?: number
}

/**
 * Host heartbeat (`GET /v1/hosts/{id}/status`).
 *
 * A failing server never disturbs an already applied listener: the heartbeat only
 * backs off (1 s doubling to 5 min) and resets on the next success.
 */
export class Heartbeat {
  readonly #options: HeartbeatOptions
  #delayMs: number
  #failures = 0

  constructor(options: HeartbeatOptions) {
    this.#options = options
    this.#delayMs = options.initialDelayMs ?? HEARTBEAT_INITIAL_MS
  }

  /** Delay before the next heartbeat. */
  get delayMs(): number {
    return this.#delayMs
  }

  /** Consecutive failures since the last success. */
  get failures(): number {
    return this.#failures
  }

  /** Forget the current backoff (e.g. after a successful bind). */
  reset(): void {
    this.#failures = 0
    this.#delayMs = this.#options.initialDelayMs ?? HEARTBEAT_INITIAL_MS
  }

  /** One heartbeat. Returns `true` on success; never throws. */
  async beat(): Promise<boolean> {
    const hostId = this.#options.hostId()
    if (hostId === null) return false
    try {
      const status = await this.#options.client.getHostStatus(hostId)
      this.reset()
      await this.#options.onStatus?.(status)
      return true
    } catch (error) {
      this.#failures += 1
      this.#delayMs = nextHeartbeatDelay(this.#delayMs, this.#options.maxDelayMs)
      const kind = isRegistrationError(error) ? error.kind : 'unknown'
      this.#options.logger?.warn(
        `dsh-link: heartbeat failed (${kind}, ${this.#failures} in a row), next in ${this.#delayMs} ms`,
      )
      return false
    }
  }

  /** Beat forever with backoff, until `signal` aborts. */
  async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      try {
        await this.#options.clock.sleep(this.#delayMs, signal)
      } catch {
        return
      }
      if (signal.aborted) return
      await this.beat()
    }
  }
}

/* ------------------------------------------------------------------ *
 * Binding list sync (architecture §3.D: every 60 s)
 * ------------------------------------------------------------------ */

export const BINDINGS_SYNC_INTERVAL_MS = 60_000
