import { describe, expect, it } from 'vitest'
import {
  DNSPOD_API_VERSION,
  DNSPOD_DEFAULT_RECORD_LINE,
  DNSPOD_TC3_ACTIONS,
  DnspodDnsProvider,
} from '../../src/dns/index.js'
import type { RecordedRequest, StubbedResponse } from './helpers.js'
import { createFetchStub, createManualClock, createQuerierStub, dnspodAction, jsonBody } from './helpers.js'

/**
 * DNSPod adapter behaviour through an in-memory fake of API 3.0.
 *
 * Every response is wrapped in the `{ Response: … }` envelope, which is where
 * DNSPod reports errors even on HTTP 200 — the adapter has to look inside it.
 */

const BASE_DOMAIN = 'example.com'
const FQDN = 'host1.example.com'
const ADDRESS = '2001:4860:4860::8888'
const TTL = 600

interface FakeDnspodRecord {
  RecordId: number
  Name: string
  Type: string
  Value: string
  TTL: number
}

interface Backend {
  records: FakeDnspodRecord[]
  writes: string[]
  server: (request: RecordedRequest) => StubbedResponse
}

function createBackend(initial: FakeDnspodRecord[] = []): Backend {
  const records = initial.map((record) => ({ ...record }))
  const writes: string[] = []
  let nextId = 500

  const respond = (body: Record<string, unknown>): StubbedResponse => ({
    body: { Response: { RequestId: 'req', ...body } },
  })

  const server = (request: RecordedRequest): StubbedResponse => {
    const params = jsonBody<Record<string, unknown>>(request)
    switch (dnspodAction(request)) {
      case DNSPOD_TC3_ACTIONS.list: {
        const matching = records.filter(
          (record) => record.Type === params.RecordType && record.Name === params.Subdomain,
        )
        return respond({
          RecordList: matching.map((record) => ({ ...record })),
          RecordCountInfo: { TotalCount: matching.length, ListCount: matching.length },
        })
      }
      case DNSPOD_TC3_ACTIONS.create: {
        const duplicate = records.find(
          (record) =>
            record.Name === params.SubDomain &&
            record.Type === params.RecordType &&
            record.Value === params.Value,
        )
        if (duplicate !== undefined) {
          return respond({
            Error: { Code: 'FailedOperation.RecordExist', Message: 'record exists' },
          })
        }
        const created: FakeDnspodRecord = {
          RecordId: nextId,
          Name: String(params.SubDomain),
          Type: String(params.RecordType),
          Value: String(params.Value),
          TTL: Number(params.TTL),
        }
        nextId += 1
        records.push(created)
        writes.push(`create:${created.RecordId}`)
        return respond({ RecordId: created.RecordId })
      }
      case DNSPOD_TC3_ACTIONS.modify: {
        const target = records.find((record) => record.RecordId === params.RecordId)
        if (target === undefined) {
          return respond({ Error: { Code: 'ResourceNotFound.NoDataOfRecord', Message: 'gone' } })
        }
        target.Value = String(params.Value)
        target.TTL = Number(params.TTL)
        writes.push(`modify:${target.RecordId}`)
        return respond({ RecordId: target.RecordId })
      }
      case DNSPOD_TC3_ACTIONS.delete: {
        const index = records.findIndex((record) => record.RecordId === params.RecordId)
        if (index < 0) {
          return respond({ Error: { Code: 'ResourceNotFound.NoDataOfRecord', Message: 'gone' } })
        }
        records.splice(index, 1)
        writes.push(`delete:${params.RecordId}`)
        return respond({})
      }
      default:
        throw new Error(`unexpected DNSPod action: ${dnspodAction(request)}`)
    }
  }

  return { records, writes, server }
}

function createProvider(backend: Backend, querier = createQuerierStub()) {
  const stub = createFetchStub(backend.server)
  const provider = new DnspodDnsProvider({
    secretId: 'AKID',
    secretKey: 'SECRET',
    baseDomain: BASE_DOMAIN,
    fetch: stub.fetch,
    clock: createManualClock(1_700_000_000_000),
    querier,
  })
  return { provider, stub }
}

describe('DnspodDnsProvider.upsertAaaa', () => {
  it('writes nothing when the address and TTL already match', async () => {
    const backend = createBackend([{ RecordId: 1, Name: 'host1', Type: 'AAAA', Value: ADDRESS, TTL }])
    const { provider, stub } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.writes).toEqual([])
    expect(stub.requests).toHaveLength(1)
    expect(dnspodAction(stub.requests[0])).toBe(DNSPOD_TC3_ACTIONS.list)
  })

  it('modifies in place when the address changed', async () => {
    const backend = createBackend([
      { RecordId: 1, Name: 'host1', Type: 'AAAA', Value: '2001:4860:4860::8844', TTL },
    ])
    const { provider, stub } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, TTL)

    expect(backend.writes).toEqual(['modify:1'])
    expect(backend.records).toHaveLength(1)
    const modify = stub.requests.map((request) => jsonBody<Record<string, unknown>>(request)).at(-1)
    expect(modify).toMatchObject({
      Domain: BASE_DOMAIN,
      RecordId: 1,
      SubDomain: 'host1',
      RecordType: 'AAAA',
      RecordLine: DNSPOD_DEFAULT_RECORD_LINE,
      Value: ADDRESS,
      TTL,
    })
  })

  it('creates with SubDomain @ for the zone apex', async () => {
    const backend = createBackend()
    const { provider, stub } = createProvider(backend)

    await provider.upsertAaaa('example.com', ADDRESS, TTL)

    expect(backend.records[0].Name).toBe('@')
    const create = stub.requests.map((request) => jsonBody<Record<string, unknown>>(request)).at(-1)
    expect(create?.SubDomain).toBe('@')
  })

  it('clamps TTL below the provider floor before comparing', async () => {
    const backend = createBackend([{ RecordId: 1, Name: 'host1', Type: 'AAAA', Value: ADDRESS, TTL: 600 }])
    const { provider } = createProvider(backend)

    await provider.upsertAaaa(FQDN, ADDRESS, 60)

    expect(backend.writes).toEqual([])
  })

  it('rethrows the conflict when the raced record holds a different address', async () => {
    let lists = 0
    const stub = createFetchStub((request) => {
      switch (dnspodAction(request)) {
        case DNSPOD_TC3_ACTIONS.list:
          lists += 1
          return {
            body: {
              Response: {
                RequestId: 'req',
                RecordList:
                  lists > 1
                    ? [{ RecordId: 9, Name: 'host1', Type: 'AAAA', Value: '2001:4860:4860::8844', TTL }]
                    : [],
              },
            },
          }
        case DNSPOD_TC3_ACTIONS.create:
          return {
            body: {
              Response: { RequestId: 'req', Error: { Code: 'FailedOperation.RecordExist', Message: 'exists' } },
            },
          }
        default:
          throw new Error(`unexpected DNSPod action: ${dnspodAction(request)}`)
      }
    })
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(1_700_000_000_000),
    })

    await expect(provider.upsertAaaa(FQDN, ADDRESS, TTL)).rejects.toMatchObject({ code: 'conflict' })
    expect(stub.requests.map(dnspodAction)).toEqual([
      DNSPOD_TC3_ACTIONS.list,
      DNSPOD_TC3_ACTIONS.create,
      DNSPOD_TC3_ACTIONS.list,
    ])
  })

  it('rejects non-global and out-of-zone addresses/names before any request', async () => {
    const backend = createBackend()
    const { provider, stub } = createProvider(backend)

    await expect(provider.upsertAaaa(FQDN, '2001:db8::1', TTL)).rejects.toMatchObject({
      code: 'invalid_request',
    })
    await expect(provider.upsertAaaa('other.example.net', ADDRESS, TTL)).rejects.toMatchObject({
      code: 'invalid_request',
    })
    expect(stub.requests).toEqual([])
  })
})

describe('DnspodDnsProvider.deleteAaaa', () => {
  it('succeeds when the record is absent', async () => {
    const backend = createBackend()
    const { provider } = createProvider(backend)
    await expect(provider.deleteAaaa(FQDN)).resolves.toBeUndefined()
    expect(backend.writes).toEqual([])
  })

  it('tolerates not_found raised during delete', async () => {
    const backend = createBackend([{ RecordId: 7, Name: 'host1', Type: 'AAAA', Value: ADDRESS, TTL }])
    // Remove behind the adapter's back so the delete hits the provider's 404.
    const original = backend.server
    const stub = createFetchStub((request) => {
      if (dnspodAction(request) === DNSPOD_TC3_ACTIONS.delete) {
        backend.records.length = 0
      }
      return original(request)
    })
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(1_700_000_000_000),
    })

    await expect(provider.deleteAaaa(FQDN)).resolves.toBeUndefined()
  })
})

describe('DnspodDnsProvider TXT records', () => {
  it('replaces the old value set', async () => {
    const backend = createBackend([
      { RecordId: 1, Name: '_acme-challenge.host1', Type: 'TXT', Value: 'old', TTL },
      { RecordId: 2, Name: '_acme-challenge.host1', Type: 'TXT', Value: 'keep', TTL },
    ])
    const { provider } = createProvider(backend)

    await provider.setTxt(FQDN, ['keep', 'new'])

    expect(backend.records.map((record) => record.Value).sort()).toEqual(['keep', 'new'])
    // Two-phase replace: write first, delete stale afterwards (CONTRACTS §11.4).
    expect(backend.writes).toEqual(['create:500', 'delete:1'])
  })

  it('writes the new value before deleting the old one (two-phase setTxt)', async () => {
    const backend = createBackend([
      { RecordId: 1, Name: '_acme-challenge.host1', Type: 'TXT', Value: 'old', TTL },
    ])
    const seen: { action: string; values: string[] }[] = []
    const stub = createFetchStub((request) => {
      const action = dnspodAction(request)
      const response = backend.server(request)
      if (action === DNSPOD_TC3_ACTIONS.create || action === DNSPOD_TC3_ACTIONS.delete) {
        seen.push({
          action,
          values: backend.records.filter((record) => record.Type === 'TXT').map((record) => record.Value).sort(),
        })
      }
      return response
    })
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(1_700_000_000_000),
    })

    await provider.setTxt(FQDN, ['new'])

    expect(seen).toEqual([
      { action: DNSPOD_TC3_ACTIONS.create, values: ['new', 'old'] },
      { action: DNSPOD_TC3_ACTIONS.delete, values: ['new'] },
    ])
  })

  it('clearTxt removes every value', async () => {
    const backend = createBackend([
      { RecordId: 1, Name: '_acme-challenge.host1', Type: 'TXT', Value: 'a', TTL },
      { RecordId: 2, Name: '_acme-challenge.host1', Type: 'TXT', Value: 'b', TTL },
    ])
    const { provider } = createProvider(backend)

    await provider.clearTxt(FQDN)

    expect(backend.records).toEqual([])
  })

  it('describeDomainTxt lists the published values', async () => {
    const backend = createBackend([
      { RecordId: 1, Name: '_acme-challenge.host1', Type: 'TXT', Value: 'a', TTL },
    ])
    const { provider } = createProvider(backend)
    await expect(provider.describeDomainTxt(FQDN)).resolves.toEqual(['a'])
  })
})

describe('DnspodDnsProvider errors and waitForTxt', () => {
  it('reports the API version and action headers', async () => {
    const backend = createBackend()
    const { provider, stub } = createProvider(backend)
    await provider.deleteAaaa(FQDN)
    expect(stub.requests[0].headers['x-tc-version']).toBe(DNSPOD_API_VERSION)
    expect(stub.requests[0].headers['x-tc-action']).toBe(DNSPOD_TC3_ACTIONS.list)
  })

  it('maps an auth failure to unauthorized', async () => {
    const stub = createFetchStub(() => ({
      status: 200,
      body: { Response: { RequestId: 'r', Error: { Code: 'AuthFailure.SignatureFailure', Message: 'bad' } } },
    }))
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(0),
    })

    await expect(provider.deleteAaaa(FQDN)).rejects.toMatchObject({ code: 'unauthorized' })
  })

  it('treats a non-JSON response as internal', async () => {
    const stub = createFetchStub(() => ({ status: 200, text: '<html>gateway</html>' }))
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(0),
    })

    await expect(provider.deleteAaaa(FQDN)).rejects.toMatchObject({ code: 'internal' })
  })

  it('maps a non-JSON gateway error by HTTP status instead of flattening it', async () => {
    // A proxy/WAF in front of the API replies with HTML: the status is the only
    // signal left, so it must reach the error-code mapping.
    const stub = createFetchStub(() => ({ status: 429, text: '<html>too many requests</html>' }))
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(0),
    })

    await expect(provider.deleteAaaa(FQDN)).rejects.toMatchObject({ code: 'rate_limited' })
  })

  it('maps a non-JSON forbidden response to forbidden', async () => {
    const stub = createFetchStub(() => ({ status: 403, text: 'Forbidden' }))
    const provider = new DnspodDnsProvider({
      secretId: 'AKID',
      secretKey: 'SECRET',
      baseDomain: BASE_DOMAIN,
      fetch: stub.fetch,
      clock: createManualClock(0),
    })

    await expect(provider.deleteAaaa(FQDN)).rejects.toMatchObject({ code: 'forbidden' })
  })

  it('waitForTxt delegates to the authoritative querier', async () => {
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 0, values: ['v'], truncated: false }),
    })
    const { provider } = createProvider(createBackend(), querier)

    await expect(provider.waitForTxt(FQDN, ['v'], 1_000)).resolves.toBe(true)
    expect(querier.txtQueries[0].ownerName).toBe('_acme-challenge.host1.example.com')
  })

  it('waitForTxt is false when the value never shows up', async () => {
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 3, values: [], truncated: false }),
    })
    const { provider } = createProvider(createBackend(), querier)

    const observation = await provider.waitForTxtReport(FQDN, ['v'], 2_000)
    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['v'])
  })
})
