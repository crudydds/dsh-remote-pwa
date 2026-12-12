import { describe, expect, it } from 'vitest'

import {
  API_CLIENT_HEADER,
  ApiError,
  createApiClient,
  describeError,
  hostCaPemUrl,
  messageForErrorCode,
} from '../src/api.ts'

const DEVICE_ID = '44444444-4444-4444-8444-444444444444'
const HOST_ID = '11111111-1111-4111-8111-111111111111'
const BINDING_ID = '22222222-2222-4222-8222-222222222222'
const CODE_ID = '33333333-3333-4333-8333-333333333333'
const ISO = '2026-12-10T12:00:00.000Z'

interface Call {
  readonly url: string
  readonly init: RequestInit
}

type FetchHandler = (url: string, init: RequestInit) => Response | Promise<Response>

function createFetch(handler: FetchHandler): { fetchImpl: typeof fetch; calls: Call[] } {
  const calls: Call[] = []
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const requestInit = init ?? {}
    calls.push({ url, init: requestInit })
    return await handler(url, requestInit)
  }) as typeof fetch
  return { fetchImpl, calls }
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

function header(call: Call, name: string): string | undefined {
  const headers = call.init.headers as Record<string, string> | undefined
  return headers?.[name]
}

const PUBLIC_JWK = { kty: 'EC', crv: 'P-256', x: 'eA', y: 'eQ' } as const

describe('createApiClient', () => {
  it('posts the invite redemption with the client header, credentials and exact body', async () => {
    const { fetchImpl, calls } = createFetch(() =>
      jsonResponse({ deviceId: DEVICE_ID, challenge: 'device-challenge', expiresAt: ISO }),
    )
    const client = createApiClient({ fetchImpl })
    const body = {
      inviteCode: 'ABCDE-FGHJK-MNPQR-STVWX-YZ2345',
      deviceName: 'iPhone',
      publicKeyJwk: PUBLIC_JWK,
      platform: 'ios',
    }

    const response = await client.redeemInvite(body)

    expect(response.deviceId).toBe(DEVICE_ID)
    expect(calls).toHaveLength(1)
    const call = calls[0]!
    expect(call.url).toBe('/v1/invites/redeem')
    expect(call.init.method).toBe('POST')
    expect(header(call, API_CLIENT_HEADER)).toBe('1')
    expect(call.init.credentials).toBe('include')
    expect(JSON.parse(String(call.init.body))).toEqual(body)
  })

  it('reads hosts with the shared schema and keeps an optional bindingId from the raw body', async () => {
    const { fetchImpl, calls } = createFetch(() =>
      jsonResponse({
        hosts: [
          {
            hostId: HOST_ID,
            fqdn: 'abcdef.dsh.example.com',
            ipv6: '2001:db8:0:1::25',
            port: 3080,
            online: true,
            lastSeenAt: ISO,
            certNotAfter: null,
            probe: null,
            hasCa: true,
            bindingId: BINDING_ID,
          },
        ],
      }),
    )
    const client = createApiClient({ fetchImpl })

    const hosts = await client.listHosts()

    expect(calls[0]!.url).toBe('/v1/devices/me/hosts')
    expect(calls[0]!.init.method).toBe('GET')
    expect(header(calls[0]!, API_CLIENT_HEADER)).toBe('1')
    expect(hosts).toHaveLength(1)
    expect(hosts[0]!.fqdn).toBe('abcdef.dsh.example.com')
    expect(hosts[0]!.bindingId).toBe(BINDING_ID)
    expect(hosts[0]!.ipv6).toBe('2001:db8:0:1::25')
    expect(hosts[0]!.hasCa).toBe(true)
  })

  it('keeps a null ipv6 / false hasCa as reported by the server', async () => {
    const { fetchImpl } = createFetch(() =>
      jsonResponse({
        hosts: [
          {
            hostId: HOST_ID,
            fqdn: 'abcdef.dsh.example.com',
            ipv6: null,
            port: null,
            online: false,
            lastSeenAt: null,
            certNotAfter: null,
            probe: null,
            hasCa: false,
          },
        ],
      }),
    )
    const client = createApiClient({ fetchImpl })

    const hosts = await client.listHosts()

    expect(hosts[0]!.ipv6).toBeNull()
    expect(hosts[0]!.hasCa).toBe(false)
  })

  it('rejects a host summary without the §15 ipv6/hasCa fields (no loose schema)', async () => {
    const { fetchImpl } = createFetch(() =>
      jsonResponse({
        hosts: [
          {
            hostId: HOST_ID,
            fqdn: 'abcdef.dsh.example.com',
            port: 3080,
            online: true,
            lastSeenAt: ISO,
            certNotAfter: null,
            probe: null,
          },
        ],
      }),
    )
    const client = createApiClient({ fetchImpl })

    const error = (await client.listHosts().catch((caught: unknown) => caught)) as ApiError

    expect(error).toBeInstanceOf(ApiError)
    expect(error.message).toContain('数据格式')
  })

  it('builds the root-certificate URL from the API route and an optional base', () => {
    expect(hostCaPemUrl(HOST_ID)).toBe(`/v1/hosts/${HOST_ID}/ca.pem`)
    expect(hostCaPemUrl(HOST_ID, 'https://api.example.com/')).toBe(
      `https://api.example.com/v1/hosts/${HOST_ID}/ca.pem`,
    )
  })

  it('reads an optional sourceIp from the host-code lookup body', async () => {
    const { fetchImpl } = createFetch(() =>
      jsonResponse({
        codeId: CODE_ID,
        hostName: '我的 Mac',
        expiresAt: ISO,
        status: 'pending',
        sourceIp: '2001:db8::1',
      }),
    )
    const client = createApiClient({ fetchImpl })

    const lookup = await client.lookupHostCode('7K3M9Q2A')

    expect(lookup.hostName).toBe('我的 Mac')
    expect(lookup.sourceIp).toBe('2001:db8::1')
  })

  it('url-encodes path parameters and sends an empty body for approve', async () => {
    const { fetchImpl, calls } = createFetch(() =>
      jsonResponse({ hostId: HOST_ID, subdomain: 'abcdef', fqdn: 'abcdef.dsh.example.com' }),
    )
    const client = createApiClient({ fetchImpl })

    const approved = await client.approveHostCode(CODE_ID)

    expect(approved.fqdn).toBe('abcdef.dsh.example.com')
    expect(calls[0]!.url).toBe(`/v1/host-codes/${CODE_ID}/approve`)
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({})
  })

  it('treats 204 as success without parsing a body', async () => {
    const { fetchImpl, calls } = createFetch(() => new Response(null, { status: 204 }))
    const client = createApiClient({ fetchImpl })

    await expect(client.deleteBinding(BINDING_ID)).resolves.toBeUndefined()

    expect(calls[0]!.url).toBe(`/v1/bindings/${BINDING_ID}`)
    expect(calls[0]!.init.method).toBe('DELETE')
    expect(calls[0]!.init.body).toBeUndefined()
    expect(header(calls[0]!, 'Content-Type')).toBeUndefined()
  })

  it('maps 429 + Retry-After into a Chinese rate-limit error', async () => {
    const { fetchImpl } = createFetch(() =>
      jsonResponse(
        { error: { code: 'rate_limited', message: 'too many requests' } },
        429,
        { 'Retry-After': '7' },
      ),
    )
    const client = createApiClient({ fetchImpl })

    const error = await client.getDeviceMe().catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(ApiError)
    const apiError = error as ApiError
    expect(apiError.code).toBe('rate_limited')
    expect(apiError.status).toBe(429)
    expect(apiError.retryAfterSeconds).toBe(7)
    expect(apiError.message).toContain('7')
    expect(apiError.message).toContain('频繁')
  })

  it('uses the contract error code and Chinese text from an error body', async () => {
    const { fetchImpl } = createFetch(() =>
      jsonResponse({ error: { code: 'unauthorized', message: 'session expired' } }, 401),
    )
    const client = createApiClient({ fetchImpl })

    const error = (await client.getDeviceMe().catch((caught: unknown) => caught)) as ApiError

    expect(error.code).toBe('unauthorized')
    expect(error.message).toBe(messageForErrorCode('unauthorized'))
    expect(describeError(error)).toBe(messageForErrorCode('unauthorized'))
  })

  it('falls back to a status-based Chinese error when the error body is not JSON', async () => {
    const { fetchImpl } = createFetch(
      () => new Response('<html>bad gateway</html>', { status: 502 }),
    )
    const client = createApiClient({ fetchImpl })

    const error = (await client.getDeviceMe().catch((caught: unknown) => caught)) as ApiError

    expect(error.code).toBe('internal')
    expect(error.message).toBe(messageForErrorCode('internal'))
  })

  it('rejects a response that does not match the shared schema', async () => {
    const { fetchImpl } = createFetch(() => jsonResponse({ hosts: [{ hostId: 'not-a-uuid' }] }))
    const client = createApiClient({ fetchImpl })

    const error = (await client.listHosts().catch((caught: unknown) => caught)) as ApiError

    expect(error).toBeInstanceOf(ApiError)
    expect(error.code).toBe('internal')
    expect(error.message).toContain('数据格式')
  })

  it('validates request bodies with the shared schema before calling fetch', async () => {
    const { fetchImpl, calls } = createFetch(() => jsonResponse({}))
    const client = createApiClient({ fetchImpl })

    const error = (await client.redeemInvite({} as never).catch((caught: unknown) => caught)) as ApiError

    expect(error.code).toBe('invalid_request')
    expect(calls).toHaveLength(0)
  })

  it('calls the contract path for passkey options (missing from the shared registry)', async () => {
    const { fetchImpl, calls } = createFetch(() =>
      jsonResponse({
        passkeyOptions: {
          challenge: 'challenge',
          rpId: 'api.example.com',
          allowCredentials: [{ id: 'cred', type: 'public-key' }],
        },
      }),
    )
    const client = createApiClient({ fetchImpl })

    const options = await client.getPasskeyOptions(DEVICE_ID)

    expect(calls[0]!.url).toBe('/v1/auth/passkey/options')
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({ deviceId: DEVICE_ID })
    expect(options.passkeyOptions).toMatchObject({ challenge: 'challenge' })
  })

  it('reports network failures as a Chinese error instead of throwing raw fetch errors', async () => {
    const { fetchImpl } = createFetch(() => {
      throw new TypeError('Failed to fetch')
    })
    const client = createApiClient({ fetchImpl })

    const error = (await client.getDeviceMe().catch((caught: unknown) => caught)) as ApiError

    expect(error.code).toBe('internal')
    expect(error.message).toContain('无法连接服务器')
  })
})
