import { describe, expect, it } from 'vitest'
import {
  BINDINGS_SYNC_INTERVAL_MS,
  HEARTBEAT_INITIAL_MS,
  HEARTBEAT_MAX_MS,
  Heartbeat,
  HOST_CODE_POLL_INITIAL_MS,
  HOST_CODE_POLL_MAX_MS,
  MAX_RATE_LIMIT_RETRIES,
  createRegistrationClient,
  heartbeatDelayForFailures,
  nextHeartbeatDelay,
  nextHostCodePollDelay,
  parseRetryAfter,
  pollHostCodeClaim,
  type FetchLike,
  type FetchResponseLike,
} from '../../src/core/registration.js'
import { RegistrationError } from '../../src/ports/registration-client.js'
import { FakeClock, FakeLogger, FakeRegistrationClient, FIXED_START_MS } from './fakes.js'

/* ------------------------------------------------------------------ *
 * Host code polling: 2 s → 3 s → 4.5 s → 6.75 s → 10 s cap
 * ------------------------------------------------------------------ */

describe('host code polling backoff', () => {
  it('starts at 2 s, multiplies by 1.5 and caps at 10 s', () => {
    expect(HOST_CODE_POLL_INITIAL_MS).toBe(2_000)
    expect(HOST_CODE_POLL_MAX_MS).toBe(10_000)

    const delays: number[] = [HOST_CODE_POLL_INITIAL_MS]
    for (let i = 0; i < 6; i += 1) {
      delays.push(nextHostCodePollDelay(delays[i]!))
    }
    expect(delays).toEqual([2_000, 3_000, 4_500, 6_750, 10_000, 10_000, 10_000])
  })

  it('sleeps 2 s → 3 s → 4.5 s → 6.75 s → 10 s and returns the claim', async () => {
    const clock = new FakeClock()
    const client = new FakeRegistrationClient()
    client.polls = [
      { status: 'pending' },
      { status: 'pending' },
      { status: 'pending' },
      { status: 'pending' },
      {
        hostId: 'host-1',
        subdomain: 'abc234',
        fqdn: 'abc234.dsh.example.test',
        deviceToken: 'device-token',
      },
    ]

    const claim = await pollHostCodeClaim({
      client,
      codeId: 'code-1',
      hostSecret: 'secret',
      expiresAt: new Date(FIXED_START_MS + 600_000).toISOString(),
      clock,
      logger: new FakeLogger(),
    })

    expect(clock.sleeps).toEqual([2_000, 3_000, 4_500, 6_750, 10_000])
    expect(claim).toEqual({
      hostId: 'host-1',
      subdomain: 'abc234',
      fqdn: 'abc234.dsh.example.test',
      deviceToken: 'device-token',
    })
    expect(client.events.filter((event) => event === 'host-code-poll')).toHaveLength(5)
  })

  it('stops polling once the host code expired (5 minute lifetime)', async () => {
    const clock = new FakeClock()
    const client = new FakeRegistrationClient()
    client.polls = [{ status: 'pending' }]

    // Expires 3.5 s from now: one 2 s poll happens, the next sleep crosses the boundary.
    const expiresAt = new Date(FIXED_START_MS + 3_500).toISOString()
    const promise = pollHostCodeClaim({
      client,
      codeId: 'code-1',
      hostSecret: 'secret',
      expiresAt,
      clock,
    })

    await expect(promise).rejects.toMatchObject({ kind: 'expired' })
    expect(clock.sleeps).toEqual([2_000, 3_000])
    expect(client.events.filter((event) => event === 'host-code-poll')).toHaveLength(1)
  })

  it('does not poll at all when the code is already expired', async () => {
    const clock = new FakeClock()
    const client = new FakeRegistrationClient()

    await expect(
      pollHostCodeClaim({
        client,
        codeId: 'code-1',
        hostSecret: 'secret',
        expiresAt: new Date(FIXED_START_MS - 1).toISOString(),
        clock,
      }),
    ).rejects.toMatchObject({ kind: 'expired' })

    expect(clock.sleeps).toEqual([])
    expect(client.events).not.toContain('host-code-poll')
  })
})

/* ------------------------------------------------------------------ *
 * Heartbeat: 1 s → 2 s → 4 s → … → 300 s cap, reset on success
 * ------------------------------------------------------------------ */

describe('heartbeat backoff', () => {
  it('doubles to the 5 minute cap', () => {
    expect(HEARTBEAT_INITIAL_MS).toBe(1_000)
    expect(HEARTBEAT_MAX_MS).toBe(300_000)
    expect(nextHeartbeatDelay(1_000)).toBe(2_000)
    expect(nextHeartbeatDelay(256_000)).toBe(300_000)
    expect(nextHeartbeatDelay(300_000)).toBe(300_000)

    expect([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12].map((n) => heartbeatDelayForFailures(n))).toEqual([
      1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 300_000, 300_000,
    ])
  })

  it('walks 1 → 2 → 4 → … → 300 s on consecutive failures and resets after success', async () => {
    const clock = new FakeClock()
    const client = new FakeRegistrationClient()
    client.statusError = new RegistrationError({ kind: 'network' })
    const heartbeat = new Heartbeat({
      client,
      clock,
      hostId: () => 'host-1',
      logger: new FakeLogger(),
    })

    expect(heartbeat.delayMs).toBe(1_000)
    const observed: number[] = []
    for (let i = 0; i < 10; i += 1) {
      expect(await heartbeat.beat()).toBe(false)
      observed.push(heartbeat.delayMs)
    }
    expect(observed).toEqual([
      2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 300_000, 300_000,
    ])
    expect(heartbeat.failures).toBe(10)

    client.statusError = null
    expect(await heartbeat.beat()).toBe(true)
    expect(heartbeat.delayMs).toBe(1_000)
    expect(heartbeat.failures).toBe(0)
  })

  it('skips the request while unbound and keeps the current backoff', async () => {
    const clock = new FakeClock()
    const client = new FakeRegistrationClient()
    client.statusError = new RegistrationError({ kind: 'network' })
    const heartbeat = new Heartbeat({ client, clock, hostId: () => null })

    expect(await heartbeat.beat()).toBe(false)
    expect(heartbeat.delayMs).toBe(1_000)
    expect(client.events).not.toContain('status')
  })

  it('sleeps between beats and stops on abort', async () => {
    const clock = new FakeClock()
    const client = new FakeRegistrationClient()
    const heartbeat = new Heartbeat({ client, clock, hostId: () => 'host-1' })

    const controller = new AbortController()
    clock.stopAfter(controller, 3)
    await heartbeat.run(controller.signal)

    // Delay resets after each success, so every wait is the initial 1 s. The third
    // sleep aborts the signal, so only two beats complete.
    expect(clock.sleeps).toEqual([1_000, 1_000, 1_000])
    expect(client.events.filter((event) => event === 'status')).toHaveLength(2)
  })

  it('syncs bindings every 60 s', () => {
    expect(BINDINGS_SYNC_INTERVAL_MS).toBe(60_000)
  })
})

/* ------------------------------------------------------------------ *
 * HTTP transport
 * ------------------------------------------------------------------ */

interface Recorded {
  url: string
  method: string
  headers: Record<string, string>
  body: string | undefined
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): FetchResponseLike {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name: string) => headers[name.toLowerCase()] ?? null },
    text: async () => (body === undefined ? '' : JSON.stringify(body)),
  }
}

function recordingFetch(
  answer: (recorded: Recorded) => FetchResponseLike | Promise<FetchResponseLike>,
): { fetch: FetchLike; recorded: Recorded[] } {
  const recorded: Recorded[] = []
  const fetch: FetchLike = async (url, init) => {
    const entry: Recorded = {
      url,
      method: init?.method ?? 'GET',
      headers: init?.headers ?? {},
      body: init?.body,
    }
    recorded.push(entry)
    return answer(entry)
  }
  return { fetch, recorded }
}

const ADDRESS_BODY = {
  changed: true,
  fqdn: 'abc234.dsh.example.test',
  ttl: 60,
  dnsUpdatedAt: '2026-01-01T00:00:00.000Z',
}

function addressClient(options: {
  answer: (recorded: Recorded) => FetchResponseLike | Promise<FetchResponseLike>
  token?: string | null
  maxAttempts?: number
  maxRetryAfterMs?: number
  requestTimeoutMs?: number
}): { client: ReturnType<typeof createRegistrationClient>; clock: FakeClock; recorded: Recorded[] } {
  const clock = new FakeClock()
  const { fetch, recorded } = recordingFetch(options.answer)
  const client = createRegistrationClient({
    server: 'https://api.example.test/',
    fetch,
    clock,
    ...(options.token === undefined ? {} : { getDeviceToken: () => options.token ?? null }),
    ...(options.maxAttempts === undefined ? {} : { maxAttempts: options.maxAttempts }),
    ...(options.maxRetryAfterMs === undefined ? {} : { maxRetryAfterMs: options.maxRetryAfterMs }),
    ...(options.requestTimeoutMs === undefined
      ? {}
      : { requestTimeoutMs: options.requestTimeoutMs }),
  })
  return { client, clock, recorded }
}

describe('HttpRegistrationClient', () => {
  it('sends the bearer token and parses the address response', async () => {
    const { client, recorded } = addressClient({
      token: 'device-token',
      answer: () => jsonResponse(200, ADDRESS_BODY),
    })

    const response = await client.updateAddress('host-1', { ipv6: '2001:db8::1', port: 3080 })
    expect(response.changed).toBe(true)
    expect(recorded[0]?.url).toBe('https://api.example.test/v1/hosts/host-1/address')
    expect(recorded[0]?.method).toBe('PUT')
    expect(recorded[0]?.headers.authorization).toBe('Bearer device-token')
    expect(JSON.parse(recorded[0]?.body ?? '{}')).toEqual({ ipv6: '2001:db8::1', port: 3080 })
  })

  it('refuses an authenticated request without a token instead of calling the network', async () => {
    const { client, recorded } = addressClient({
      answer: () => jsonResponse(200, ADDRESS_BODY),
    })

    await expect(client.getHostStatus('host-1')).rejects.toMatchObject({
      kind: 'unauthorized',
    })
    expect(recorded).toHaveLength(0)
  })

  it('honours Retry-After on 429 and then succeeds', async () => {
    let attempt = 0
    const { client, clock } = addressClient({
      token: 'device-token',
      answer: () => {
        attempt += 1
        return attempt === 1
          ? jsonResponse(429, { error: { code: 'rate_limited', message: 'slow down' } }, { 'retry-after': '2' })
          : jsonResponse(200, ADDRESS_BODY)
      },
    })

    const response = await client.updateAddress('host-1', { ipv6: '2001:db8::1', port: 3080 })
    expect(response.changed).toBe(true)
    expect(clock.sleeps).toEqual([2_000])
    expect(attempt).toBe(2)
  })

  it('gives up on a Retry-After longer than the inline budget', async () => {
    const { client, clock } = addressClient({
      token: 'device-token',
      answer: () =>
        jsonResponse(429, { error: { code: 'rate_limited', message: 'slow down' } }, { 'retry-after': '3600' }),
    })

    await expect(
      client.updateAddress('host-1', { ipv6: '2a01:4f8::1', port: 3080 }),
    ).rejects.toMatchObject({ kind: 'rate_limited', retryAfterMs: 3_600_000 })
    // The long Retry-After is not waited inline; only the bounded transport retry runs.
    expect(clock.sleeps).toEqual([500])
  })

  it('does not spend the maxAttempts budget on 429 waits', async () => {
    let attempt = 0
    const { client, clock } = addressClient({
      token: 'device-token',
      // A single transport attempt: without a separate 429 budget the first 429 would
      // be the only retry this client ever gets.
      maxAttempts: 1,
      answer: () => {
        attempt += 1
        return attempt <= MAX_RATE_LIMIT_RETRIES
          ? jsonResponse(
              429,
              { error: { code: 'rate_limited', message: 'slow down' } },
              { 'retry-after': '1' },
            )
          : jsonResponse(200, ADDRESS_BODY)
      },
    })

    const response = await client.updateAddress('host-1', { ipv6: '2001:db8::1', port: 3080 })
    expect(response.changed).toBe(true)
    expect(attempt).toBe(MAX_RATE_LIMIT_RETRIES + 1)
    expect(clock.sleeps).toEqual([1_000, 1_000, 1_000])
  })

  it('stops after MAX_RATE_LIMIT_RETRIES inline waits', async () => {
    let attempt = 0
    const { client, clock } = addressClient({
      token: 'device-token',
      answer: () => {
        attempt += 1
        return jsonResponse(
          429,
          { error: { code: 'rate_limited', message: 'slow down' } },
          { 'retry-after': '2' },
        )
      },
    })

    await expect(
      client.updateAddress('host-1', { ipv6: '2001:db8::1', port: 3080 }),
    ).rejects.toMatchObject({ kind: 'rate_limited' })
    expect(clock.sleeps).toEqual([2_000, 2_000, 2_000])
    expect(attempt).toBe(MAX_RATE_LIMIT_RETRIES + 1)
  })

  it('maps 401/403/404/410 to the matching error kind', async () => {
    const cases: Array<[number, string]> = [
      [401, 'unauthorized'],
      [403, 'forbidden'],
      [404, 'not_found'],
      [410, 'expired'],
      [500, 'http'],
    ]

    for (const [status, kind] of cases) {
      const { client } = addressClient({
        token: 'device-token',
        answer: () => jsonResponse(status, { error: { code: 'internal', message: 'nope' } }),
      })
      await expect(client.getHostStatus('host-1')).rejects.toMatchObject({ kind, status })
    }
  })

  it('reports a schema mismatch as invalid_response', async () => {
    const { client } = addressClient({
      token: 'device-token',
      answer: () => jsonResponse(200, { unexpected: true }),
    })
    await expect(client.getHostStatus('host-1')).rejects.toMatchObject({
      kind: 'invalid_response',
    })
  })

  it('reports a non-JSON body as invalid_response', async () => {
    const { client } = addressClient({
      token: 'device-token',
      answer: () => ({
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => '<html>oops</html>',
      }),
    })
    await expect(client.getHostStatus('host-1')).rejects.toMatchObject({
      kind: 'invalid_response',
    })
  })

  it('bounds a hanging request with a timeout', async () => {
    const { client } = addressClient({
      token: 'device-token',
      requestTimeoutMs: 5,
      answer: () =>
        new Promise<FetchResponseLike>((_resolve, reject) => {
          setTimeout(() => {
            const error = new Error('aborted')
            error.name = 'AbortError'
            reject(error)
          }, 1)
        }),
    })

    await expect(client.getHostStatus('host-1')).rejects.toMatchObject({ kind: 'timeout' })
  })

  it('treats a 202 pending poll as a normal response', async () => {
    const { client } = addressClient({
      answer: () => jsonResponse(202, { status: 'pending' }),
    })
    await expect(client.pollHostCodeToken('code-1', 'secret')).resolves.toEqual({
      status: 'pending',
    })
  })

  it('parses Retry-After in both RFC 9110 forms', () => {
    const now = Date.parse('2026-01-01T00:00:00.000Z')
    expect(parseRetryAfter('3', now)).toBe(3_000)
    expect(parseRetryAfter('Thu, 01 Jan 2026 00:00:05 GMT', now)).toBe(5_000)
    expect(parseRetryAfter('garbage', now)).toBeUndefined()
    expect(parseRetryAfter(null, now)).toBeUndefined()
    expect(parseRetryAfter('  7 ', now)).toBe(7_000)
  })
})

/* ------------------------------------------------------------------ *
 * Certificate report: the CA certificate travels with it (§15.4)
 * ------------------------------------------------------------------ */

describe('reportCertificate (§15.4 CA 上报)', () => {
  const NOT_BEFORE = '2026-01-01T00:00:00.000Z'
  const NOT_AFTER = '2026-04-01T00:00:00.000Z'
  const CA_PEM = '-----BEGIN CERTIFICATE-----\nlocal-ca\n-----END CERTIFICATE-----\n'

  it('sends caPem when there is a local CA and omits the key without one', async () => {
    const { client, recorded } = addressClient({
      token: 'device-token',
      answer: () => jsonResponse(204, undefined),
    })

    await client.reportCertificate('host-1', {
      notBefore: NOT_BEFORE,
      notAfter: NOT_AFTER,
      caPem: CA_PEM,
    })

    expect(recorded[0]?.url).toBe('https://api.example.test/v1/hosts/host-1/certificate')
    expect(recorded[0]?.method).toBe('PUT')
    expect(recorded[0]?.headers.authorization).toBe('Bearer device-token')
    expect(JSON.parse(recorded[0]?.body ?? '{}')).toEqual({
      notBefore: NOT_BEFORE,
      notAfter: NOT_AFTER,
      caPem: CA_PEM,
    })

    // `certMode=acme`: no CA certificate, so the key must be absent (not `null`).
    await client.reportCertificate('host-1', { notBefore: NOT_BEFORE, notAfter: NOT_AFTER })
    const body = JSON.parse(recorded[1]?.body ?? '{}') as Record<string, unknown>
    expect(body).toEqual({ notBefore: NOT_BEFORE, notAfter: NOT_AFTER })
    expect(Object.keys(body)).not.toContain('caPem')
  })
})
