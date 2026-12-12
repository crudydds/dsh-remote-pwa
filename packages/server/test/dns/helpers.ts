import type { Clock } from '@dsh-link/shared'
import type { AuthoritativeQuerier, TxtLookupResult } from '../../src/dns/authoritative.js'
import type { FetchLike, FetchRequestInit, HttpResponseLike } from '../../src/dns/http.js'

/**
 * Test doubles for the DNS layer: a recording `fetch`, a manual clock and an
 * authoritative querier stub. Everything the adapters touch is injected, so the
 * suite performs **zero** network I/O (docs/TASKS.md T3 acceptance #3).
 */

export interface RecordedRequest {
  url: string
  method: string
  headers: Record<string, string>
  body?: string
}

export interface StubbedResponse {
  status?: number
  /** Serialized JSON body; ignored when `text` is set. */
  body?: unknown
  /** Raw response text (use for non-JSON error bodies). */
  text?: string
}

export type StubResponder = (
  request: RecordedRequest,
  index: number,
) => StubbedResponse | Promise<StubbedResponse>

export interface FetchStub {
  fetch: FetchLike
  requests: RecordedRequest[]
}

/** A `fetch` that records every call and answers from `handler`. */
export function createFetchStub(handler: StubResponder): FetchStub {
  const requests: RecordedRequest[] = []
  const fetch: FetchLike = async (url: string, init: FetchRequestInit): Promise<HttpResponseLike> => {
    const request: RecordedRequest = { url, method: init.method, headers: { ...init.headers } }
    if (init.body !== undefined) request.body = init.body
    requests.push(request)
    const stubbed = await handler(request, requests.length - 1)
    const status = stubbed.status ?? 200
    const text = stubbed.text ?? JSON.stringify(stubbed.body ?? {})
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => text,
    }
  }
  return { fetch, requests }
}

/** `?a=1&b=2` → `{ a: '1', b: '2' }` (no `URLSearchParams` dependency). */
export function parseQuery(url: string): Record<string, string> {
  const out: Record<string, string> = {}
  const start = url.indexOf('?')
  if (start < 0) return out
  for (const pair of url.slice(start + 1).split('&')) {
    if (pair.length === 0) continue
    const eq = pair.indexOf('=')
    const key = eq < 0 ? pair : pair.slice(0, eq)
    const value = eq < 0 ? '' : pair.slice(eq + 1)
    out[decodeURIComponent(key)] = decodeURIComponent(value)
  }
  return out
}

export interface ManualClock extends Clock {
  advance(ms: number): void
  set(epochMs: number): void
  /** Every sleep duration requested, in order. */
  readonly sleeps: readonly number[]
}

/**
 * Clock whose `sleep` advances time immediately.
 *
 * `waitForTxt` polls against `clock.now()`, so a manual clock keeps the suite
 * fast and fully deterministic instead of sleeping for real.
 */
export function createManualClock(start = 1_700_000_000_000): ManualClock {
  let now = start
  const sleeps: number[] = []
  return {
    now: () => now,
    sleep: async (ms: number) => {
      sleeps.push(ms)
      now += Math.max(0, ms)
    },
    advance(ms: number) {
      now += ms
    },
    set(epochMs: number) {
      now = epochMs
    },
    get sleeps() {
      return sleeps
    },
  }
}

export interface QuerierStubOptions {
  nameservers?: string[]
  resolveNs?: (zone: string) => Promise<string[]>
  queryTxt?: (nameserver: string, ownerName: string) => Promise<TxtLookupResult>
}

export interface QuerierStub extends AuthoritativeQuerier {
  readonly nsResolves: string[]
  readonly txtQueries: { nameserver: string; ownerName: string }[]
}

/** Authoritative querier stub with call recording. */
export function createQuerierStub(options: QuerierStubOptions = {}): QuerierStub {
  const nsResolves: string[] = []
  const txtQueries: { nameserver: string; ownerName: string }[] = []
  return {
    nsResolves,
    txtQueries,
    async resolveNs(zone: string): Promise<string[]> {
      nsResolves.push(zone)
      if (options.resolveNs !== undefined) return options.resolveNs(zone)
      return options.nameservers ?? ['ns1.example.net', 'ns2.example.net']
    },
    async queryTxt(nameserver: string, ownerName: string): Promise<TxtLookupResult> {
      txtQueries.push({ nameserver, ownerName })
      if (options.queryTxt !== undefined) return options.queryTxt(nameserver, ownerName)
      return { rcode: 0, values: [], truncated: false }
    },
  }
}

/** Aliyun RPC action name from a recorded request URL. */
export function aliyunAction(request: RecordedRequest): string {
  return parseQuery(request.url).Action ?? ''
}

/** DNSPod action name from the signed header. */
export function dnspodAction(request: RecordedRequest): string {
  return request.headers['x-tc-action'] ?? ''
}

/** Parsed JSON body of a recorded request, typed by the caller. */
export function jsonBody<T>(request: RecordedRequest): T {
  if (request.body === undefined) throw new Error('recorded request has no body')
  return JSON.parse(request.body) as T
}
