import { describe, expect, it } from 'vitest'
import { ALIYUN_DNS_API_VERSION, AliyunDnsProvider } from '../../src/dns/index.js'
import type { RecordedRequest, StubbedResponse } from './helpers.js'
import { createFetchStub, createManualClock, createQuerierStub, parseQuery } from './helpers.js'

/**
 * Aliyun adapter behaviour, exercised through an in-memory fake of the OpenAPI
 * (`DescribeDomainRecords`/`Add`/`Update`/`Delete`) — no socket is ever opened.
 *
 * What is being pinned here:
 *  - `upsertAaaa` is idempotent (same value + same effective TTL ⇒ zero writes);
 *  - a changed address updates in place instead of adding a second AAAA;
 *  - losing the read/write race (duplicate at `AddDomainRecord`) is recovered;
 *  - deleting an absent record succeeds;
 *  - `setTxt` replaces the whole TXT set instead of appending.
 */

const BASE_DOMAIN = 'dsh.example.com'
const FQDN = 'abc123.dsh.example.com'
const RR = 'abc123'
const ADDRESS = '2001:4860:4860::8888'
const TTL = 600 // Aliyun's free-tier floor, so no clamping surprises

interface FakeAliyunRecord {
  RecordId: string
  RR: string
  Type: string
  Value: string
  TTL: number
}

interface AliyunBackend {
  records: FakeAliyunRecord[]
  /** Ordered `add|update|delete:<id>` log of mutating calls. */
  writes: string[]
  server: (request: RecordedRequest) => StubbedResponse
}

function createAliyunBackend(
  initial: FakeAliyunRecord[] = [],
  options: { failDeleteWithNotFound?: boolean } = {},
): AliyunBackend {
  const records = initial.map((record) => ({ ...record }))
  const writes: string[] = []
  let nextId = 100

  const server = (request: RecordedRequest): StubbedResponse => {
    const params = parseQuery(request.url)
    switch (params.Action) {
      case 'DescribeDomainRecords': {
        const type = params.TypeKeyWord ?? ''
        const rr = params.RRKeyWord ?? ''
        const matching = records.filter((record) => record.RR === rr && record.Type === type)
        return {
          body: {
            RequestId: 'req',
            TotalCount: matching.length,
            DomainRecords: { Record: matching.map((record) => ({ ...record })) },
          },
        }
      }
      case 'AddDomainRecord': {
        const duplicate = records.find(
          (record) =>
            record.RR === params.RR &&
            record.Type === params.Type &&
            record.Value === params.Value,
        )
        if (duplicate !== undefined) {
          return {
            status: 400,
            body: { RequestId: 'req', Code: 'DomainRecordDuplicate', Message: 'record exists' },
          }
        }
        const created: FakeAliyunRecord = {
          RecordId: String(nextId),
          RR: params.RR ?? '',
          Type: params.Type ?? '',
          Value: params.Value ?? '',
          TTL: Number(params.TTL ?? TTL),
        }
        nextId += 1
        records.push(created)
        writes.push(`add:${created.RecordId}`)
        return { body: { RequestId: 'req', RecordId: created.RecordId } }
      }
      case 'UpdateDomainRecord': {
        const target = records.find((record) => record.RecordId === params.RecordId)
        if (target === undefined) {
          return {
            status: 400,
            body: { RequestId: 'req', Code: 'InvalidRecordId.NotFound', Message: 'no such record' },
          }
        }
        target.RR = params.RR ?? target.RR
        target.Value = params.Value ?? target.Value
        target.TTL = Number(params.TTL ?? target.TTL)
        writes.push(`update:${target.RecordId}`)
        return { body: { RequestId: 'req', RecordId: target.RecordId } }
      }
      case 'DeleteDomainRecord': {
        if (options.failDeleteWithNotFound === true) {
          return {
            status: 400,
            body: { RequestId: 'req', Code: 'InvalidRecordId.NotFound', Message: 'gone' },
          }
        }
        const index = records.findIndex((record) => record.RecordId === params.RecordId)
        if (index < 0) {
          return {
            status: 400,
            body: { RequestId: 'req', Code: 'InvalidRecordId.NotFound', Message: 'gone' },
          }
        }
        records.splice(index, 1)
        writes.push(`delete:${params.RecordId}`)
        return { body: { RequestId: 'req', RecordId: params.RecordId } }
      }
      default:
        throw new Error(`unexpected Aliyun action: ${String(params.Action)}`)
    }
  }

  return { records, writes, server }
}

function createProvider(
  backend: AliyunBackend,
  options: { querier?: ReturnType<typeof createQuerierStub> } = {},
): { provider: AliyunDnsProvider; stub: ReturnType<typeof createFetchStub> } {
  const stub = createFetchStub(backend.server)
  const provider = new AliyunDnsProvider({
    accessKeyId: 'AKID',
    accessKeySecret: 'secret',
    baseDomain: BASE_DOMAIN,
    fetch: stub.fetch,
    clock: createManualClock(),
    nonce: () => 'nonce',
    querier: options.querier ?? createQuerierStub(),
  })
  return { provider, stub }
}

describe('AliyunDnsProvider.upsertAaaa', () => {
  it('writes nothing when the record already holds the same address and TTL', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL },
    ])
    const { provider, stub } = createProvider(backend)
    const before = backend.records.map((record) => record.Value)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.writes).toEqual([])
    expect(backend.records.map((record) => record.Value)).toEqual(before)
    // Only the lookup happened.
    expect(stub.requests).toHaveLength(1)
    expect(parseQuery(stub.requests[0].url).Action).toBe('DescribeDomainRecords')
  })

  it('treats a sub-floor TTL request as the clamped TTL (still no write)', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL: 600 },
    ])
    const { provider } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, 60)

    expect(backend.writes).toEqual([])
  })

  it('updates in place when the address changed', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR, Type: 'AAAA', Value: '2001:4860:4860::8844', TTL },
    ])
    const { provider, stub } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.writes).toEqual(['update:1'])
    expect(backend.records).toHaveLength(1)
    expect(backend.records[0].Value).toBe(ADDRESS)
    const update = stub.requests.map((request) => parseQuery(request.url)).find((q) => q.Action === 'UpdateDomainRecord')
    expect(update).toMatchObject({ RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL: String(TTL) })
  })

  it('adds a record when the name has none', async () => {
    const backend = createAliyunBackend()
    const { provider, stub } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.writes).toHaveLength(1)
    expect(backend.writes[0].startsWith('add:')).toBe(true)
    expect(backend.records).toHaveLength(1)
    const add = stub.requests.map((request) => parseQuery(request.url)).find((q) => q.Action === 'AddDomainRecord')
    expect(add).toMatchObject({
      DomainName: BASE_DOMAIN,
      RR,
      Type: 'AAAA',
      Value: ADDRESS,
      TTL: String(TTL),
    })
  })

  it('removes duplicate records for the same address instead of leaving both', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL },
      { RecordId: '2', RR, Type: 'AAAA', Value: ADDRESS, TTL },
    ])
    const { provider } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.records).toHaveLength(1)
    expect(backend.writes).toEqual(['delete:2'])
  })

  it('only updates the TTL when the address is right but the TTL drifted', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL: 1200 },
    ])
    const { provider } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.writes).toEqual(['update:1'])
    expect(backend.records[0].TTL).toBe(TTL)
  })

  it('adopts the record when AddDomainRecord loses a race', async () => {
    // First lookup sees nothing, the add conflicts, the re-read finds the winner.
    const responses: StubbedResponse[] = [
      { body: { RequestId: 'r', TotalCount: 0, DomainRecords: { Record: [] } } },
      { status: 400, body: { RequestId: 'r', Code: 'DomainRecordDuplicate', Message: 'exists' } },
      {
        body: {
          RequestId: 'r',
          TotalCount: 1,
          DomainRecords: {
            Record: [{ RecordId: '9', RR, Type: 'AAAA', Value: ADDRESS, TTL }],
          },
        },
      },
      { body: { RequestId: 'r', RecordId: '9' } },
    ]
    const stub = createFetchStub(() => responses.shift() ?? { status: 500, body: {} })
    const provider = new AliyunDnsProvider({
      accessKeyId: 'AKID',
      accessKeySecret: 'secret',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(),
      nonce: () => 'nonce',
    })

    await expect(provider.upsertAaaa(FQDN, ADDRESS, TTL)).resolves.toBeUndefined()

    const actions = stub.requests.map((request) => parseQuery(request.url).Action)
    expect(actions).toEqual([
      'DescribeDomainRecords',
      'AddDomainRecord',
      'DescribeDomainRecords',
      'UpdateDomainRecord',
    ])
  })

  it('rethrows the conflict when the raced record holds a different address', async () => {
    // The re-read after the conflict only shows an address this call never
    // asked for: adopting it would rewrite a semantically unrelated record.
    const responses: StubbedResponse[] = [
      { body: { RequestId: 'r', TotalCount: 0, DomainRecords: { Record: [] } } },
      { status: 400, body: { RequestId: 'r', Code: 'DomainRecordDuplicate', Message: 'exists' } },
      {
        body: {
          RequestId: 'r',
          TotalCount: 1,
          DomainRecords: {
            Record: [
              { RecordId: '9', RR, Type: 'AAAA', Value: '2001:4860:4860::8844', TTL },
            ],
          },
        },
      },
    ]
    const stub = createFetchStub(() => responses.shift() ?? { status: 500, body: {} })
    const provider = new AliyunDnsProvider({
      accessKeyId: 'AKID',
      accessKeySecret: 'secret',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(),
      nonce: () => 'nonce',
    })

    await expect(provider.upsertAaaa(FQDN, ADDRESS, TTL)).rejects.toMatchObject({ code: 'conflict' })
    // No rewrite and no delete of the unrelated record.
    expect(stub.requests.map((request) => parseQuery(request.url).Action)).toEqual([
      'DescribeDomainRecords',
      'AddDomainRecord',
      'DescribeDomainRecords',
    ])
  })

  it('refuses an address that is not global unicast', async () => {
    const backend = createAliyunBackend()
    const { provider } = createProvider(backend)

    await expect(provider.upsertAaaa(FQDN, '2001:db8::1', TTL)).rejects.toMatchObject({
      code: 'invalid_request',
    })
    await expect(provider.upsertAaaa(FQDN, 'fd00::1', TTL)).rejects.toMatchObject({
      code: 'invalid_request',
    })
    expect(backend.writes).toEqual([])
  })

  it('refuses a fqdn outside DSH_BASE_DOMAIN (no cross-zone writes)', async () => {
    const backend = createAliyunBackend()
    const { provider, stub } = createProvider(backend)

    await expect(
      provider.upsertAaaa('victim.example.net', ADDRESS, TTL),
    ).rejects.toMatchObject({ code: 'invalid_request' })
    await expect(
      provider.upsertAaaa('evil.dsh.example.com.attacker.test', ADDRESS, TTL),
    ).rejects.toMatchObject({ code: 'invalid_request' })
    expect(stub.requests).toEqual([])
  })
})

describe('AliyunDnsProvider.deleteAaaa', () => {
  it('succeeds when the record does not exist', async () => {
    const backend = createAliyunBackend()
    const { provider, stub } = createProvider(backend)

    await expect(provider.deleteAaaa(FQDN)).resolves.toBeUndefined()

    expect(backend.writes).toEqual([])
    expect(stub.requests).toHaveLength(1)
  })

  it('deletes every AAAA record for the name', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL },
      { RecordId: '2', RR, Type: 'AAAA', Value: '2001:4860:4860::8844', TTL },
    ])
    const { provider } = createProvider(backend)

    await provider.deleteAaaa(FQDN)

    expect(backend.records).toHaveLength(0)
    expect(backend.writes).toEqual(['delete:1', 'delete:2'])
  })

  it('tolerates a provider-side not_found during delete', async () => {
    const backend = createAliyunBackend(
      [{ RecordId: '1', RR, Type: 'AAAA', Value: ADDRESS, TTL }],
      { failDeleteWithNotFound: true },
    )
    const { provider } = createProvider(backend)

    await expect(provider.deleteAaaa(FQDN)).resolves.toBeUndefined()
  })
})

describe('AliyunDnsProvider TXT records', () => {
  it('replaces old values instead of appending', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'old', TTL },
      { RecordId: '2', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'keep', TTL },
    ])
    const { provider, stub } = createProvider(backend)

    await provider.setTxt(FQDN, ['keep', 'new'])

    expect(backend.records.filter((record) => record.Type === 'TXT').map((record) => record.Value).sort()).toEqual([
      'keep',
      'new',
    ])
    // Two-phase replace: the new value is written before the stale one is
    // removed, so the visible set is never empty (CONTRACTS §11.4).
    expect(backend.writes).toEqual(['add:100', 'delete:1'])
    // The TXT owner name is `_acme-challenge.<fqdn>`.
    const lookups = stub.requests.map((request) => parseQuery(request.url))
    expect(lookups[0]).toMatchObject({
      Action: 'DescribeDomainRecords',
      RRKeyWord: '_acme-challenge.abc123',
      TypeKeyWord: 'TXT',
    })
  })

  it('writes the new value before deleting the old one (two-phase setTxt)', async () => {
    // The state seen *after each write lands* is recorded: the order is what
    // keeps the owner name from being momentarily empty (CONTRACTS §11.4).
    const backend = createAliyunBackend([
      { RecordId: '1', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'old', TTL },
    ])
    const seen: { action: string; values: string[] }[] = []
    const stub = createFetchStub((request) => {
      const action = parseQuery(request.url).Action ?? ''
      const response = backend.server(request)
      if (action === 'AddDomainRecord' || action === 'DeleteDomainRecord') {
        seen.push({
          action,
          values: backend.records.filter((record) => record.Type === 'TXT').map((record) => record.Value).sort(),
        })
      }
      return response
    })
    const provider = new AliyunDnsProvider({
      accessKeyId: 'AKID',
      accessKeySecret: 'secret',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(),
      nonce: () => 'nonce',
    })

    await provider.setTxt(FQDN, ['new'])

    expect(seen).toEqual([
      { action: 'AddDomainRecord', values: ['new', 'old'] },
      { action: 'DeleteDomainRecord', values: ['new'] },
    ])
  })

  it('is a no-op when the value set is unchanged', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'v', TTL },
    ])
    const { provider, stub } = createProvider(backend)

    await provider.setTxt(FQDN, ['v'])

    expect(backend.writes).toEqual([])
    expect(stub.requests).toHaveLength(1)
  })

  it('deduplicates requested values', async () => {
    const backend = createAliyunBackend()
    const { provider } = createProvider(backend)

    await provider.setTxt(FQDN, ['v', 'v'])

    expect(backend.records).toHaveLength(1)
  })

  it('replaces with an empty set when asked for no values', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'a', TTL },
    ])
    const { provider } = createProvider(backend)

    await provider.setTxt(FQDN, [])

    expect(backend.records).toHaveLength(0)
  })

  it('clearTxt deletes every TXT value at the name', async () => {
    const backend = createAliyunBackend([
      { RecordId: '1', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'a', TTL },
      { RecordId: '2', RR: '_acme-challenge.abc123', Type: 'TXT', Value: 'b', TTL },
    ])
    const { provider } = createProvider(backend)

    await provider.clearTxt(FQDN)

    expect(backend.records).toHaveLength(0)
    expect(backend.writes).toEqual(['delete:1', 'delete:2'])
  })

  it('clearTxt on a name with no TXT records is a no-op', async () => {
    const backend = createAliyunBackend()
    const { provider } = createProvider(backend)

    await expect(provider.clearTxt(FQDN)).resolves.toBeUndefined()
    expect(backend.writes).toEqual([])
  })
})

describe('AliyunDnsProvider errors and waitForTxt', () => {
  it('maps an OpenAPI error body to DnsProviderError', async () => {
    const stub = createFetchStub(() => ({
      status: 403,
      body: { RequestId: 'r', Code: 'SignatureDoesNotMatch', Message: 'bad signature' },
    }))
    const provider = new AliyunDnsProvider({
      accessKeyId: 'AKID',
      accessKeySecret: 'secret',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(),
    })

    await expect(provider.deleteAaaa(FQDN)).rejects.toMatchObject({
      name: 'DnsProviderError',
      code: 'unauthorized',
    })
  })

  it('maps throttling to rate_limited', async () => {
    const stub = createFetchStub(() => ({
      status: 429,
      body: { RequestId: 'r', Code: 'Throttling.User', Message: 'slow down' },
    }))
    const provider = new AliyunDnsProvider({
      accessKeyId: 'AKID',
      accessKeySecret: 'secret',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(),
    })

    await expect(provider.deleteAaaa(FQDN)).rejects.toMatchObject({ code: 'rate_limited' })
  })

  it('query parameters stay a superset of the documented v1 requirement', async () => {
    const backend = createAliyunBackend()
    const { provider, stub } = createProvider(backend)

    await provider.deleteAaaa(FQDN)

    const query = parseQuery(stub.requests[0].url)
    expect(query.Version).toBe(ALIYUN_DNS_API_VERSION)
    for (const key of [
      'AccessKeyId',
      'Action',
      'Format',
      'SignatureMethod',
      'SignatureNonce',
      'SignatureVersion',
      'Timestamp',
      'Version',
      'Signature',
    ]) {
      expect(query[key]).toBeTruthy()
    }
  })

  it('waitForTxt returns true once every value is visible on every NS', async () => {
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net', 'ns2.example.net'],
      queryTxt: async () => ({ rcode: 0, values: ['v1', 'v2'], truncated: false }),
    })
    const { provider } = createProvider(createAliyunBackend(), { querier })

    await expect(provider.waitForTxt(FQDN, ['v1', 'v2'], 1000)).resolves.toBe(true)
    // The authoritative query targets the ACME owner name and the base domain.
    expect(querier.nsResolves).toEqual([BASE_DOMAIN])
    expect(querier.txtQueries.map((query) => query.ownerName)).toEqual([
      '_acme-challenge.abc123.dsh.example.com',
      '_acme-challenge.abc123.dsh.example.com',
    ])
  })

  it('waitForTxt returns false after the timeout and reports the missing values', async () => {
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 0, values: ['only-this'], truncated: false }),
    })
    const { provider } = createProvider(createAliyunBackend(), { querier })

    const observation = await provider.waitForTxtReport(FQDN, ['only-this', 'never'], 5_000)

    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['never'])
    expect(observation.nameservers).toHaveLength(2)
  })
})
