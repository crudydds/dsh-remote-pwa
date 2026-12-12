import type { Clock, DnsProvider } from '@dsh-link/shared'
import { createSystemQuerier, type AuthoritativeQuerier } from './authoritative.js'
import { hmacSha1Base64, randomNonce } from './crypto.js'
import { canonicalQueryString, isoUtcSecond, percentEncode } from './encoding.js'
import { DnsProviderError, describeError, isDnsProviderError } from './errors.js'
import { defaultFetch, parseJsonBody, systemClock, type FetchLike, type HttpResponseLike } from './http.js'
import {
  assertTtl,
  normalizeAaaaValue,
  normalizeFqdn,
  splitFqdn,
  splitTxtOwner,
  txtOwnerName,
  uniqueValues,
} from './naming.js'
import { assertCredential, assertTtlRange, clampTtl, partitionByValue } from './records.js'
import { waitForTxt, type TxtVisibility } from './wait.js'

/**
 * Aliyun DNS (云解析 / `alidns.aliyuncs.com`) adapter, RPC style, **signature
 * v1 (HMAC-SHA1)**.
 *
 * Signing rules implemented (Aliyun "签名方法 v1"):
 *  1. every request parameter, `AccessKeyId`/`Action`/`Format`/
 *     `SignatureMethod`/`SignatureNonce`/`SignatureVersion`/`Timestamp`/
 *     `Version` included, is percent-encoded with RFC 3986 (space is `%20`,
 *     never `+`; `*` is `%2A`; `~` stays literal);
 *  2. keys are sorted ASCII-ascending and joined with `&` — that is the
 *     canonicalized query string;
 *  3. `StringToSign = "GET" + "&" + percentEncode("/") + "&" +
 *     percentEncode(canonicalizedQueryString)`;
 *  4. `Signature = base64(HMAC-SHA1(AccessKeySecret + "&", StringToSign))`,
 *     appended to the query as `&Signature=<percent-encoded>`.
 *
 * The canonicalization is pinned by a test against the published example from
 * Aliyun's own documentation (`OLeaidS1JvxuMvnyHOwuJ+uX5qY=`), which is why the
 * `+`/`%20`/`~`/`*` handling above is load bearing.
 */

export const ALIYUN_DNS_ENDPOINT = 'https://alidns.aliyuncs.com'
export const ALIYUN_DNS_API_VERSION = '2015-01-09'

/** Aliyun free-tier TTL floor; a lower value is rejected by the API. */
export const ALIYUN_MIN_TTL_SECONDS = 600
export const ALIYUN_MAX_TTL_SECONDS = 86_400

export interface AliyunV1Signature {
  /** Sorted, percent-encoded `k=v&…` string that is signed. */
  canonicalQuery: string
  /** The exact `StringToSign` handed to HMAC-SHA1 (kept for tests/logs). */
  stringToSign: string
  /** Base64 HMAC-SHA1 digest. */
  signature: string
  /** `canonicalQuery&Signature=…`, i.e. the full query string of the request. */
  query: string
}

/**
 * Sign an Aliyun RPC request with signature v1. Pure: same input ⇒ same output.
 */
export function signAliyunV1(
  params: Readonly<Record<string, string>>,
  accessKeySecret: string,
): AliyunV1Signature {
  const canonicalQuery = canonicalQueryString(params)
  const stringToSign = `GET&${percentEncode('/')}&${percentEncode(canonicalQuery)}`
  const signature = hmacSha1Base64(`${accessKeySecret}&`, stringToSign)
  return {
    canonicalQuery,
    stringToSign,
    signature,
    query: `${canonicalQuery}&Signature=${percentEncode(signature)}`,
  }
}

interface AliyunApiRecord {
  RecordId?: string
  RR?: string
  Type?: string
  Value?: string
  TTL?: number
}

interface DescribeDomainRecordsResponse {
  TotalCount?: number
  DomainRecords?: { Record?: AliyunApiRecord[] }
}

interface AliyunRecord {
  recordId: string
  rr: string
  type: string
  value: string
  ttl: number
}

export interface AliyunDnsProviderOptions {
  accessKeyId: string
  accessKeySecret: string
  /** `DSH_BASE_DOMAIN`; fqdns outside it are refused. */
  baseDomain: string
  /** Defaults to `https://alidns.aliyuncs.com` (no trailing slash). */
  endpoint?: string
  apiVersion?: string
  fetch?: FetchLike
  clock?: Clock
  /** `SignatureNonce` source; inject for byte-exact request tests. */
  nonce?: () => string
  querier?: AuthoritativeQuerier
  /** Provider TTL floor. Default 600 (Aliyun free tier rejects lower). */
  minTtl?: number
  maxTtl?: number
  /** TTL written on TXT records. Default 600. */
  txtTtl?: number
  wait?: { initialDelayMs?: number; maxDelayMs?: number }
}

const PAGE_SIZE = 500
const MAX_PAGES = 20

/** Map an Aliyun `Code`/HTTP status onto a contract error code. */
export function mapAliyunErrorCode(code: string | undefined, status: number): DnsProviderError['code'] {
  const name = code ?? ''
  if (
    name.startsWith('InvalidAccessKeyId') ||
    name === 'SignatureDoesNotMatch' ||
    name === 'IncompleteSignature' ||
    name === 'InvalidSignature'
  ) {
    return 'unauthorized'
  }
  if (name.startsWith('Forbidden') || name === 'NoPermission' || name === 'NoRamPermission') {
    return 'forbidden'
  }
  if (
    name === 'DomainRecordNotBelongToUser' ||
    name === 'InvalidRecordId.NotFound' ||
    name === 'DomainNotExist' ||
    name === 'InvalidDomainName.NoExist' ||
    name === 'RecordNotExist'
  ) {
    return 'not_found'
  }
  if (name.startsWith('Throttling') || name === 'ServiceBusy' || status === 429) return 'rate_limited'
  if (name === 'DomainRecordDuplicate' || name === 'DomainRecordConflict' || name === 'DomainRecordRRConflict') {
    return 'conflict'
  }
  if (name.startsWith('InvalidParameter') || name.startsWith('InvalidDomainName')) return 'invalid_request'
  if (status === 401) return 'unauthorized'
  if (status === 403) return 'forbidden'
  if (status === 404) return 'not_found'
  return 'internal'
}

function aliyunFailure(status: number, body: string): DnsProviderError {
  let code: string | undefined
  let message: string | undefined
  try {
    const parsed = JSON.parse(body) as { Code?: string; Message?: string }
    code = typeof parsed.Code === 'string' ? parsed.Code : undefined
    message = typeof parsed.Message === 'string' ? parsed.Message : undefined
  } catch {
    /* error bodies are not always JSON; the status code carries the signal */
  }
  const summary = `Aliyun DNS error${code !== undefined ? ` ${code}` : ''}${
    message !== undefined ? `: ${message}` : ''
  } (HTTP ${status})`
  return new DnsProviderError(mapAliyunErrorCode(code, status), summary, {
    status,
    code,
    message,
  })
}

export class AliyunDnsProvider implements DnsProvider {
  readonly name = 'aliyun'

  private readonly baseDomain: string
  private readonly zone: string
  private readonly accessKeyId: string
  private readonly accessKeySecret: string
  private readonly apiVersion: string
  private readonly endpoint: string
  private readonly fetch: FetchLike
  private readonly clock: Clock
  private readonly nonce: () => string
  private readonly querier: AuthoritativeQuerier
  private readonly minTtl: number
  private readonly maxTtl: number
  private readonly txtTtl: number
  private readonly waitOptions: { initialDelayMs?: number; maxDelayMs?: number }

  constructor(options: AliyunDnsProviderOptions) {
    assertCredential(options.accessKeyId, 'ALIYUN_ACCESS_KEY_ID')
    assertCredential(options.accessKeySecret, 'ALIYUN_ACCESS_KEY_SECRET')
    this.baseDomain = normalizeFqdn(options.baseDomain)
    this.zone = this.baseDomain
    this.accessKeyId = options.accessKeyId
    this.accessKeySecret = options.accessKeySecret
    this.apiVersion = options.apiVersion ?? ALIYUN_DNS_API_VERSION
    this.endpoint = (options.endpoint ?? ALIYUN_DNS_ENDPOINT).replace(/\/+$/, '')
    this.fetch = options.fetch ?? defaultFetch()
    this.clock = options.clock ?? systemClock
    this.nonce = options.nonce ?? randomNonce
    this.querier = options.querier ?? createSystemQuerier()
    this.minTtl = options.minTtl ?? ALIYUN_MIN_TTL_SECONDS
    this.maxTtl = options.maxTtl ?? ALIYUN_MAX_TTL_SECONDS
    this.txtTtl = options.txtTtl ?? this.minTtl
    this.waitOptions = options.wait ?? {}
    assertTtlRange(this.minTtl, this.maxTtl)
  }

  async upsertAaaa(fqdn: string, ipv6: string, ttl: number): Promise<void> {
    const { rr } = splitFqdn(fqdn, this.baseDomain)
    const value = normalizeAaaaValue(ipv6)
    const effectiveTtl = this.clampTtl(assertTtl(ttl))

    const existing = await this.listRecords(rr, 'AAAA')
    const { matching, others } = partitionByValue(existing, value)

    const keep = matching[0]
    if (keep !== undefined) {
      // Idempotent path: the value is already there, so only a TTL drift (or a
      // duplicated record) produces a write. Same value + same TTL = 0 calls.
      if (keep.ttl !== effectiveTtl) {
        await this.updateRecord(keep.recordId, rr, 'AAAA', value, effectiveTtl)
      }
      for (const duplicate of matching.slice(1)) await this.deleteRecord(duplicate.recordId, true)
      for (const other of others) await this.deleteRecord(other.recordId, true)
      return
    }

    const reuse = others[0]
    if (reuse !== undefined) {
      await this.updateRecord(reuse.recordId, rr, 'AAAA', value, effectiveTtl)
      for (const other of others.slice(1)) await this.deleteRecord(other.recordId, true)
      return
    }

    try {
      await this.addRecord(rr, 'AAAA', value, effectiveTtl)
    } catch (error) {
      // Fallback: someone (another server instance, or the previous attempt that
      // timed out after the write landed) created the record between our read
      // and our write. Adopt it instead of surfacing a spurious failure.
      if (!isDnsProviderError(error) || error.code !== 'conflict') throw error
      const raced = await this.listRecords(rr, 'AAAA')
      // Only adopt a record that already holds *our* address: any other value
      // belongs to a different intent, and rewriting (then deleting the rest)
      // would clobber a record this call never meant to touch.
      const target = raced.find((record) => record.value.toLowerCase() === value.toLowerCase())
      if (target === undefined) throw error
      await this.updateRecord(target.recordId, rr, 'AAAA', value, effectiveTtl)
      for (const stale of raced) {
        if (stale.recordId !== target.recordId) await this.deleteRecord(stale.recordId, true)
      }
    }
  }

  async deleteAaaa(fqdn: string): Promise<void> {
    const { rr } = splitFqdn(fqdn, this.baseDomain)
    const existing = await this.listRecords(rr, 'AAAA')
    // Deleting an absent record is a no-op, not an error (docs/TASKS.md T3).
    for (const record of existing) await this.deleteRecord(record.recordId, true)
  }

  /** Replaces the whole `_acme-challenge.<fqdn>` TXT set. */
  async setTxt(fqdn: string, values: string[]): Promise<void> {
    const { rr } = splitTxtOwner(fqdn, this.baseDomain)
    await this.replaceTxt(rr, uniqueValues(values))
  }

  async clearTxt(fqdn: string): Promise<void> {
    const { rr } = splitTxtOwner(fqdn, this.baseDomain)
    await this.replaceTxt(rr, [])
  }

  async waitForTxt(fqdn: string, values: string[], timeoutMs: number): Promise<boolean> {
    const observation = await this.waitForTxtReport(fqdn, values, timeoutMs)
    return observation.visible
  }

  /**
   * `waitForTxt` with the observation attached.
   *
   * The port only promises a boolean, but `PUT /v1/hosts/{id}/acme-challenge`
   * has to return `{ visible, nameservers }` (docs/CONTRACTS.md §2.3), so the
   * extra detail is exposed here instead of making the route re-discover NS.
   */
  async waitForTxtReport(fqdn: string, values: string[], timeoutMs: number): Promise<TxtVisibility> {
    return waitForTxt({
      querier: this.querier,
      clock: this.clock,
      zone: this.zone,
      ownerName: txtOwnerName(fqdn),
      values,
      timeoutMs,
      initialDelayMs: this.waitOptions.initialDelayMs,
      maxDelayMs: this.waitOptions.maxDelayMs,
    })
  }

  /**
   * TXT values currently published at `_acme-challenge.<fqdn>`.
   *
   * Named after the action list in docs/TASKS.md; Aliyun has no
   * `DescribeDomainTxt` action, so it maps to `DescribeDomainRecords` filtered
   * to `Type=TXT` (see the adapter mapping table in the delivery note).
   */
  async describeDomainTxt(fqdn: string): Promise<string[]> {
    const { rr } = splitTxtOwner(fqdn, this.baseDomain)
    const records = await this.listRecords(rr, 'TXT')
    return records.map((record) => record.value)
  }

  private clampTtl(ttl: number): number {
    return clampTtl(ttl, this.minTtl, this.maxTtl)
  }

  private commonParams(action: string): Record<string, string> {
    return {
      AccessKeyId: this.accessKeyId,
      Action: action,
      Format: 'JSON',
      SignatureMethod: 'HMAC-SHA1',
      SignatureNonce: this.nonce(),
      SignatureVersion: '1.0',
      Timestamp: isoUtcSecond(this.clock.now()),
      Version: this.apiVersion,
    }
  }

  private async call<T>(action: string, params: Readonly<Record<string, string>>): Promise<T> {
    const all: Record<string, string> = { ...this.commonParams(action), ...params }
    const signed = signAliyunV1(all, this.accessKeySecret)
    const url = `${this.endpoint}/?${signed.query}`

    let response: HttpResponseLike
    try {
      response = await this.fetch(url, { method: 'GET', headers: { accept: 'application/json' } })
    } catch (error) {
      throw new DnsProviderError(
        'internal',
        `Aliyun DNS ${action} request failed: ${describeError(error)}`,
      )
    }
    const body = await response.text()
    if (!response.ok) throw aliyunFailure(response.status, body)
    return parseJsonBody<T>(body, `Aliyun DNS ${action}`)
  }

  private async listRecords(rr: string, type: 'AAAA' | 'TXT'): Promise<AliyunRecord[]> {
    const records: AliyunRecord[] = []
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const response = await this.call<DescribeDomainRecordsResponse>('DescribeDomainRecords', {
        DomainName: this.zone,
        RRKeyWord: rr,
        TypeKeyWord: type,
        SearchMode: 'EXACT',
        PageNumber: String(page),
        PageSize: String(PAGE_SIZE),
      })
      const batch = response.DomainRecords?.Record ?? []
      for (const record of batch) {
        if (
          typeof record.RecordId !== 'string' ||
          typeof record.RR !== 'string' ||
          typeof record.Type !== 'string' ||
          typeof record.Value !== 'string'
        ) {
          continue
        }
        // Filters are applied provider-side too, but never act on a record this
        // layer did not ask for: an EXACT/LIKE mismatch would otherwise let a
        // write touch a sibling name.
        if (record.RR !== rr || record.Type.toUpperCase() !== type) continue
        records.push({
          recordId: record.RecordId,
          rr: record.RR,
          type: record.Type.toUpperCase(),
          value: record.Value,
          ttl: typeof record.TTL === 'number' ? record.TTL : 0,
        })
      }
      if (batch.length < PAGE_SIZE) break
    }
    return records
  }

  private async addRecord(rr: string, type: 'AAAA' | 'TXT', value: string, ttl: number): Promise<string> {
    const response = await this.call<{ RecordId?: string }>('AddDomainRecord', {
      DomainName: this.zone,
      RR: rr,
      Type: type,
      Value: value,
      TTL: String(ttl),
    })
    return typeof response.RecordId === 'string' ? response.RecordId : ''
  }

  private async updateRecord(
    recordId: string,
    rr: string,
    type: 'AAAA' | 'TXT',
    value: string,
    ttl: number,
  ): Promise<void> {
    await this.call<{ RecordId?: string }>('UpdateDomainRecord', {
      RecordId: recordId,
      RR: rr,
      Type: type,
      Value: value,
      TTL: String(ttl),
    })
  }

  /** Delete one record; `ignoreNotFound` makes an absent record a no-op. */
  private async deleteRecord(recordId: string, ignoreNotFound: boolean): Promise<void> {
    try {
      await this.call<{ RecordId?: string }>('DeleteDomainRecord', { RecordId: recordId })
    } catch (error) {
      if (ignoreNotFound && isDnsProviderError(error) && error.code === 'not_found') return
      throw error
    }
  }

  /**
   * Replaces the TXT set in **two phases**: write first, delete second.
   *
   * Ordering is the point. With "delete extras, then write missing", the owner
   * name briefly holds neither the old nor the new value — a validator reading
   * in that window sees `NXDOMAIN`/empty, and any concurrent order's value (or
   * ours, if the write then fails) is lost. Writing the missing values first
   * makes the visible set the *union* of old and new for the whole transition,
   * so no observable instant is emptier than either end state; the deletes at
   * the end only remove values nobody needs any more.
   *
   * **Single-writer constraint (CONTRACTS §11.4)**: `setTxt` is a replace
   * (覆盖) operation and the maps of this layer assume *one ACME order per
   * host*. Two concurrent orders for the same owner name are not supported —
   * the second one's `setTxt` would delete the first one's value. The ordering
   * above only narrows the window; it cannot make concurrent orders safe.
   * `clearTxt` (used by `DnsChallengeWriter.cleanup`) keeps its old semantics
   * and still deletes every value.
   */
  private async replaceTxt(rr: string, target: readonly string[]): Promise<void> {
    const existing = await this.listRecords(rr, 'TXT')
    const wanted = new Set(target)
    const ttl = this.clampTtl(this.txtTtl)
    const kept = new Map<string, AliyunRecord>()
    const duplicates: AliyunRecord[] = []

    for (const record of existing) {
      if (!wanted.has(record.value)) continue // deleted in phase 2
      if (kept.has(record.value)) {
        duplicates.push(record)
        continue
      }
      kept.set(record.value, record)
    }

    // Phase 1 — make every wanted value present at the target TTL.
    for (const value of target) {
      const current = kept.get(value)
      if (current !== undefined) {
        if (current.ttl !== ttl) await this.updateRecord(current.recordId, rr, 'TXT', value, ttl)
        continue
      }
      try {
        await this.addRecord(rr, 'TXT', value, ttl)
      } catch (error) {
        if (!isDnsProviderError(error) || error.code !== 'conflict') throw error
        const raced = await this.listRecords(rr, 'TXT')
        if (!raced.some((record) => record.value === value)) throw error
      }
    }

    // Phase 2 — remove what the target set does not contain (plus duplicates of
    // values that stay). Only now is it safe for the name to lose a record.
    for (const record of existing) {
      if (!wanted.has(record.value)) await this.deleteRecord(record.recordId, true)
    }
    for (const duplicate of duplicates) await this.deleteRecord(duplicate.recordId, true)
  }
}


