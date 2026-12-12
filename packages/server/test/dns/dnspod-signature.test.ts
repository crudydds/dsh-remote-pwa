import { describe, expect, it } from 'vitest'
import {
  DNSPOD_DEFAULT_RECORD_LINE,
  DNSPOD_TASK_ACTIONS,
  DNSPOD_TC3_ACTIONS,
  DnspodDnsProvider,
  mapDnspodErrorCode,
  signTc3,
} from '../../src/dns/index.js'
import { createFetchStub, createManualClock, dnspodAction, jsonBody } from './helpers.js'

/**
 * TC3-HMAC-SHA256 — fixed input, fixed expected output.
 *
 * The expected strings below were derived from the published algorithm with an
 * independent implementation (not this one) and then frozen, so a refactor that
 * silently changes the canonical request is caught here rather than by a
 * production `AuthFailure.SignatureFailure`.
 */

const FIXED_PAYLOAD =
  '{"Domain":"example.com","SubDomain":"host1","RecordType":"AAAA","Value":"2001:db8::1","TTL":60}'
const FIXED_TIMESTAMP = 1_700_000_000 // 2023-11-14T22:13:20Z

const EXPECTED_CANONICAL_REQUEST = [
  'POST',
  '/',
  '',
  'content-type:application/json; charset=utf-8',
  'host:dnspod.tencentcloudapi.com',
  'x-tc-action:createrecord',
  '',
  'content-type;host;x-tc-action',
  'e15339d70453d45ba2a71ea8e53201e2daeca0413b0ad08cf5d80b68969afaf0',
].join('\n')

const EXPECTED_STRING_TO_SIGN = [
  'TC3-HMAC-SHA256',
  '1700000000',
  '2023-11-14/dnspod/tc3_request',
  '075358d52fb18dd2fcb1eaaa08ab80ff219285d311edf21a4dc7d9cb28aad152',
].join('\n')

const EXPECTED_SIGNATURE = '80506c43606ca6db28465e017de3a0546f6e9415cf1361a0e8e0b2ebec265b1b'

const SIGN_INPUT = {
  secretId: 'AKIDEXAMPLE0123456789abcdef',
  secretKey: 'SECRETexample0123456789abcdef',
  action: 'CreateRecord',
  payload: FIXED_PAYLOAD,
  timestamp: FIXED_TIMESTAMP,
  host: 'dnspod.tencentcloudapi.com',
}

describe('signTc3', () => {
  it('builds the documented canonical request', () => {
    expect(signTc3(SIGN_INPUT).canonicalRequest).toBe(EXPECTED_CANONICAL_REQUEST)
  })

  it('builds the documented string-to-sign', () => {
    expect(signTc3(SIGN_INPUT).stringToSign).toBe(EXPECTED_STRING_TO_SIGN)
  })

  it('derives the frozen signature', () => {
    expect(signTc3(SIGN_INPUT).signature).toBe(EXPECTED_SIGNATURE)
  })

  it('formats the Authorization header', () => {
    expect(signTc3(SIGN_INPUT).authorization).toBe(
      `TC3-HMAC-SHA256 Credential=AKIDEXAMPLE0123456789abcdef/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=${EXPECTED_SIGNATURE}`,
    )
  })

  it('derives the UTC credential-scope date from the timestamp', () => {
    // 1700000000 = 2023-11-14T22:13:20Z; a local-time date would yield 11-15.
    expect(signTc3(SIGN_INPUT).date).toBe('2023-11-14')
    expect(signTc3({ ...SIGN_INPUT, timestamp: 1_700_000_000 + 3_600 }).date).toBe('2023-11-14')
    expect(signTc3({ ...SIGN_INPUT, timestamp: 1_700_000_000 + 7_200 }).date).toBe('2023-11-15')
  })

  it('lowercases the action inside the canonical headers', () => {
    const upper = signTc3({ ...SIGN_INPUT, action: 'DescribeRecordList' })
    expect(upper.canonicalRequest).toContain('x-tc-action:describerecordlist\n')
    expect(upper.canonicalHeaders).toBe(
      'content-type:application/json; charset=utf-8\nhost:dnspod.tencentcloudapi.com\nx-tc-action:describerecordlist\n',
    )
  })

  it('hashes the payload so any body change changes the signature', () => {
    const other = signTc3({ ...SIGN_INPUT, payload: FIXED_PAYLOAD.replace('60', '600') })
    expect(other.signature).not.toBe(EXPECTED_SIGNATURE)
    expect(other.canonicalRequest).not.toBe(EXPECTED_CANONICAL_REQUEST)
  })

  it('is deterministic and secret-dependent', () => {
    expect(signTc3(SIGN_INPUT).signature).toBe(signTc3(SIGN_INPUT).signature)
    expect(signTc3({ ...SIGN_INPUT, secretKey: 'another-secret' }).signature).not.toBe(EXPECTED_SIGNATURE)
  })
})

describe('mapDnspodErrorCode', () => {
  it.each([
    ['AuthFailure.SignatureFailure', 401, 'unauthorized'],
    ['AuthFailure.SecretIdNotFound', 200, 'unauthorized'],
    ['UnauthorizedOperation', 403, 'forbidden'],
    ['RequestLimitExceeded', 200, 'rate_limited'],
    ['ResourceNotFound.NoDataOfRecord', 200, 'not_found'],
    ['FailedOperation.RecordExist', 200, 'conflict'],
    ['InvalidParameter.RecordType', 200, 'invalid_request'],
    ['InternalError', 500, 'internal'],
    [undefined, 429, 'rate_limited'],
    [undefined, 503, 'internal'],
  ] as const)('maps %s/%s → %s', (code, status, expected) => {
    expect(mapDnspodErrorCode(code, status)).toBe(expected)
  })
})

describe('DnspodDnsProvider request shape', () => {
  const listResponse = (records: unknown[]) => ({
    Response: { RequestId: 'req-1', RecordList: records, RecordCountInfo: { TotalCount: records.length } },
  })

  function buildProvider(handler: Parameters<typeof createFetchStub>[0], actions?: typeof DNSPOD_TASK_ACTIONS) {
    const clock = createManualClock(FIXED_TIMESTAMP * 1000)
    const stub = createFetchStub(handler)
    const provider = new DnspodDnsProvider({
      secretId: SIGN_INPUT.secretId,
      secretKey: SIGN_INPUT.secretKey,
      baseDomain: 'example.com',
      fetch: stub.fetch,
      clock,
      actions,
    })
    return { provider, stub, clock }
  }

  it('sends the TC3 headers, the action and a body signed verbatim', async () => {
    const { provider, stub } = buildProvider(() => ({ body: listResponse([]) }))

    await provider.deleteAaaa('host1.example.com')

    expect(stub.requests).toHaveLength(1)
    const request = stub.requests[0]
    expect(request.method).toBe('POST')
    expect(request.url).toBe('https://dnspod.tencentcloudapi.com')
    expect(request.headers['content-type']).toBe('application/json; charset=utf-8')
    expect(request.headers['x-tc-action']).toBe(DNSPOD_TC3_ACTIONS.list)
    expect(request.headers['x-tc-version']).toBe('2021-03-23')
    expect(request.headers['x-tc-timestamp']).toBe(String(FIXED_TIMESTAMP))
    expect(request.headers.authorization).toMatch(
      new RegExp(
        `^TC3-HMAC-SHA256 Credential=${SIGN_INPUT.secretId}/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=[0-9a-f]{64}$`,
      ),
    )

    // The Authorization header must cover the exact bytes that were sent.
    const body = request.body ?? ''
    const recomputed = signTc3({
      secretId: SIGN_INPUT.secretId,
      secretKey: SIGN_INPUT.secretKey,
      action: request.headers['x-tc-action'] ?? '',
      payload: body,
      timestamp: Number(request.headers['x-tc-timestamp']),
      host: 'dnspod.tencentcloudapi.com',
    })
    expect(recomputed.authorization).toBe(request.headers.authorization)

    const params = jsonBody<Record<string, unknown>>(request)
    expect(params).toEqual({
      Domain: 'example.com',
      Subdomain: 'host1',
      RecordType: 'AAAA',
      RecordLine: DNSPOD_DEFAULT_RECORD_LINE,
      Limit: 3000,
      Offset: 0,
    })
  })

  it('omits X-TC-Region unless configured', async () => {
    const { provider, stub } = buildProvider(() => ({ body: listResponse([]) }))
    await provider.deleteAaaa('host1.example.com')
    expect(stub.requests[0].headers['x-tc-region']).toBeUndefined()

    const withRegion = new DnspodDnsProvider({
      secretId: 'id',
      secretKey: 'key',
      baseDomain: 'example.com',
      region: 'ap-guangzhou',
      fetch: stub.fetch,
      clock: createManualClock(0),
    })
    await withRegion.deleteAaaa('host1.example.com')
    expect(stub.requests[1].headers['x-tc-region']).toBe('ap-guangzhou')
  })

  it('creates records with SubDomain/RecordLine/Value/TTL and a numeric body TTL', async () => {
    const { provider, stub } = buildProvider((request) =>
      dnspodAction(request) === DNSPOD_TC3_ACTIONS.list
        ? { body: listResponse([]) }
        : { body: { Response: { RequestId: 'r', RecordId: 42 } } },
    )

    await provider.upsertAaaa('host1.example.com', '2001:4860:4860::8888', 600)

    expect(stub.requests.map(dnspodAction)).toEqual([
      DNSPOD_TC3_ACTIONS.list,
      DNSPOD_TC3_ACTIONS.create,
    ])
    expect(jsonBody(stub.requests[1])).toEqual({
      Domain: 'example.com',
      SubDomain: 'host1',
      RecordType: 'AAAA',
      RecordLine: DNSPOD_DEFAULT_RECORD_LINE,
      Value: '2001:4860:4860::8888',
      TTL: 600,
    })
  })

  it('can target the action names listed in the task sheet', async () => {
    const { provider, stub } = buildProvider(() => ({ body: listResponse([]) }), DNSPOD_TASK_ACTIONS)
    await provider.deleteAaaa('host1.example.com')
    expect(stub.requests[0].headers['x-tc-action']).toBe('RecordList')
  })

  it('rejects a missing Response envelope instead of returning an empty record list', async () => {
    const { provider } = buildProvider(() => ({ body: { RequestId: 'x' } }))
    await expect(provider.deleteAaaa('host1.example.com')).rejects.toMatchObject({ code: 'internal' })
  })

  it('maps an API error inside a 200 response', async () => {
    const { provider } = buildProvider(() => ({
      body: {
        Response: {
          RequestId: 'r',
          Error: { Code: 'AuthFailure.SignatureFailure', Message: 'signature invalid' },
        },
      },
    }))
    await expect(provider.deleteAaaa('host1.example.com')).rejects.toMatchObject({
      name: 'DnsProviderError',
      code: 'unauthorized',
    })
  })
})
