import type { Clock, DnsProvider } from '@dsh-link/shared'
import { createSystemQuerier, type AuthoritativeQuerier } from './authoritative.js'
import { hmacSha256, sha256Hex, toHex } from './crypto.js'
import { unixSeconds, utcDateStamp } from './encoding.js'
import { DnsProviderError, describeError, isDnsProviderError } from './errors.js'
import { defaultFetch, systemClock, type FetchLike, type HttpResponseLike } from './http.js'
import { assertTtl, normalizeAaaaValue, normalizeFqdn, splitFqdn, splitTxtOwner, txtOwnerName, uniqueValues } from './naming.js'
import { assertCredential, assertTtlRange, clampTtl, partitionByValue, type ProviderRecord } from './records.js'
import { waitForTxt, type TxtVisibility } from './wait.js'

/**
 * DNSPod adapter over Tencent Cloud **API 3.0**, signed with
 * **TC3-HMAC-SHA256**.
 *
 * Signing rules implemented (Tencent Cloud "签名方法 v3"):
 *
 * ```
 * canonicalRequest = POST \n / \n <canonical query> \n
 *                    content-type:…\nhost:…\nx-tc-action:<lowercased action>\n
 *                    \n
 *                    content-type;host;x-tc-action \n
 *                    hex(sha256(payload))
 * stringToSign     = "TC3-HMAC-SHA256" \n <unix seconds> \n
 *                    "<utc date>/dnspod/tc3_request" \n
 *                    hex(sha256(canonicalRequest))
 * kDate    = HMAC-SHA256("TC3" + SecretKey, date)
 * kService = HMAC-SHA256(kDate, "dnspod")
 * kSigning = HMAC-SHA256(kService, "tc3_request")
 * signature = hex(HMAC-SHA256(kSigning, stringToSign))
 * Authorization = "TC3-HMAC-SHA256 Credential=<SecretId>/<scope>, " +
 *                 "SignedHeaders=content-type;host;x-tc-action, Signature=<hex>"
 * ```
 *
 * `RecordLine` is `默认` (docs/TASKS.md T3).
 */

/** Verified against Tencent Cloud's DNSPod API 3.0 documentation. */
export const DNSPOD_API_HOST = 'dnspod.tencentcloudapi.com'
export const DNSPOD_API_VERSION = '2021-03-23'
export const DNSPOD_SERVICE = 'dnspod'
export const DNSPOD_DEFAULT_RECORD_LINE = '默认'
/** DNSPod (free plan) rejects TTLs below 600. */
export const DNSPOD_MIN_TTL_SECONDS = 600
export const DNSPOD_MAX_TTL_SECONDS = 86_400

export interface DnspodActionNames {
  create: string
  modify: string
  delete: string
  list: string
  lines: string
}

/** Tencent Cloud API 3.0 action names (the verified defaults). */
export const DNSPOD_TC3_ACTIONS: DnspodActionNames = {
  create: 'CreateRecord',
  modify: 'ModifyRecord',
  delete: 'DeleteRecord',
  list: 'DescribeRecordList',
  lines: 'DescribeRecordLineList',
}

/**
 * The `RecordCreate`/`RecordModify`/… naming from docs/TASKS.md T3.
 *
 * It does not correspond to any DNSPod endpoint that exists today (the classis
 * `dnsapi.cn` v2 API uses `Record.Create` and token auth, not TC3), but it is
 * kept selectable so a gateway using that mapping can be targetted without
 * touching this file.
 */
export const DNSPOD_TASK_ACTIONS: DnspodActionNames = {
  create: 'RecordCreate',
  modify: 'RecordModify',
  delete: 'RecordDelete',
  list: 'RecordList',
  lines: 'RecordLineList',
}

export interface Tc3SignInput {
  secretId: string
  secretKey: string
  action: string
  /** Request body, signed verbatim — it must be the exact bytes sent. */
  payload: string
  /** Unix seconds (the `X-TC-Timestamp` value). */
  timestamp: number
  /** Host header value, e.g. `dnspod.tencentcloudapi.com`. */
  host: string
  service?: string
  contentType?: string
  canonicalUri?: string
  canonicalQuery?: string
}

export interface Tc3Signature {
  canonicalRequest: string
  canonicalHeaders: string
  signedHeaders: string
  credentialScope: string
  stringToSign: string
  signature: string
  authorization: string
  /** `YYYY-MM-DD` in UTC, part of the credential scope. */
  date: string
}

export const TC3_ALGORITHM = 'TC3-HMAC-SHA256'
export const TC3_CONTENT_TYPE = 'application/json; charset=utf-8'
export const TC3_SIGNED_HEADERS = 'content-type;host;x-tc-action'

/** Pure TC3-HMAC-SHA256 signer. Same input ⇒ same output. */
export function signTc3(input: Tc3SignInput): Tc3Signature {
  const service = input.service ?? DNSPOD_SERVICE
  const contentType = input.contentType ?? TC3_CONTENT_TYPE
  const canonicalUri = input.canonicalUri ?? '/'
  const canonicalQuery = input.canonicalQuery ?? ''
  const date = utcDateStamp(input.timestamp * 1000)

  const canonicalHeaders =
    `content-type:${contentType}\n` +
    `host:${input.host}\n` +
    `x-tc-action:${input.action.toLowerCase()}\n`
  const signedHeaders = TC3_SIGNED_HEADERS
  const hashedPayload = sha256Hex(input.payload)
  const canonicalRequest = [
    'POST',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    hashedPayload,
  ].join('\n')

  const credentialScope = `${date}/${service}/tc3_request`
  const stringToSign = [
    TC3_ALGORITHM,
    String(input.timestamp),
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n')

  const secretDate = hmacSha256(`TC3${input.secretKey}`, date)
  const secretService = hmacSha256(secretDate, service)
  const secretSigning = hmacSha256(secretService, 'tc3_request')
  const signature = toHex(hmacSha256(secretSigning, stringToSign))
  const authorization = `${TC3_ALGORITHM} Credential=${input.secretId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`

  return {
    canonicalRequest,
    canonicalHeaders,
    signedHeaders,
    credentialScope,
    stringToSign,
    signature,
    authorization,
    date,
  }
}

interface DnspodApiRecord {
  RecordId?: number | string
  Name?: string
  Type?: string
  Value?: string
  TTL?: number
  Line?: string
}

interface DnspodRecord extends ProviderRecord {
  name: string
  type: string
}

interface DnspodRecordListResponse {
  RecordList?: DnspodApiRecord[]
  RecordCountInfo?: { TotalCount?: number; ListCount?: number }
}

interface DnspodRecordLineListResponse {
  LineList?: { LineName?: string; LineId?: string }[]
}

interface DnspodErrorBody {
  Code?: string
  Message?: string
}

interface DnspodEnvelope {
  Response?: { Error?: DnspodErrorBody; RequestId?: string } & Record<string, unknown>
}

export interface DnspodRecordLine {
  lineName: string
  lineId: string
}

export interface DnspodDnsProviderOptions {
  secretId: string
  secretKey: string
  baseDomain: string
  /** Defaults to `dnspod.tencentcloudapi.com`; must match the endpoint host. */
  host?: string
  endpoint?: string
  apiVersion?: string
  service?: string
  /** Optional `X-TC-Region`; DNSPod does not require it. */
  region?: string
  actions?: Partial<DnspodActionNames>
  fetch?: FetchLike
  clock?: Clock
  querier?: AuthoritativeQuerier
  recordLine?: string
  minTtl?: number
  maxTtl?: number
  txtTtl?: number
  wait?: { initialDelayMs?: number; maxDelayMs?: number }
}

const LIST_LIMIT = 3000
const MAX_PAGES = 5

export function mapDnspodErrorCode(code: string | undefined, status: number): DnsProviderError['code'] {
  const name = code ?? ''
  if (name.startsWith('AuthFailure') || name === '1014' || status === 401) return 'unauthorized'
  if (name === 'UnauthorizedOperation' || name === 'Forbidden' || status === 403) return 'forbidden'
  if (name === 'RequestLimitExceeded' || status === 429) return 'rate_limited'
  if (name.startsWith('ResourceNotFound') || name === 'InvalidParameter.RecordIdNotFound' || status === 404) {
    return 'not_found'
  }
  if (
    name === 'FailedOperation.RecordExist' ||
    name === 'InvalidParameter.DomainRecordExist' ||
    name === 'ResourceUnavailable.RecordExist' ||
    name === '1029'
  ) {
    return 'conflict'
  }
  if (name.startsWith('InvalidParameter')) return 'invalid_request'
  return 'internal'
}

function dnspodFailure(error: DnspodErrorBody, status: number): DnsProviderError {
  const code = typeof error.Code === 'string' ? error.Code : undefined
  const message = typeof error.Message === 'string' ? error.Message : undefined
  const summary = `DNSPod error${code !== undefined ? ` ${code}` : ''}${
    message !== undefined ? `: ${message}` : ''
  } (HTTP ${status})`
  return new DnsProviderError(mapDnspodErrorCode(code, status), summary, { status, code, message })
}

export class DnspodDnsProvider implements DnsProvider {
  readonly name = 'dnspod'

  private readonly baseDomain: string
  private readonly zone: string
  private readonly secretId: string
  private readonly secretKey: string
  private readonly host: string
  private readonly endpoint: string
  private readonly apiVersion: string
  private readonly service: string
  private readonly region: string | undefined
  private readonly actions: DnspodActionNames
  private readonly fetch: FetchLike
  private readonly clock: Clock
  private readonly querier: AuthoritativeQuerier
  private readonly recordLine: string
  private readonly minTtl: number
  private readonly maxTtl: number
  private readonly txtTtl: number
  private readonly waitOptions: { initialDelayMs?: number; maxDelayMs?: number }

  constructor(options: DnspodDnsProviderOptions) {
    assertCredential(options.secretId, 'DNSPOD_SECRET_ID')
    assertCredential(options.secretKey, 'DNSPOD_SECRET_KEY')
    this.baseDomain = normalizeFqdn(options.baseDomain)
    this.zone = this.baseDomain
    this.secretId = options.secretId
    this.secretKey = options.secretKey
    this.host = (options.host ?? DNSPOD_API_HOST).replace(/^https?:\/\//, '').replace(/\/+$/, '')
    this.endpoint = (options.endpoint ?? `https://${this.host}`).replace(/\/+$/, '')
    this.apiVersion = options.apiVersion ?? DNSPOD_API_VERSION
    this.service = options.service ?? DNSPOD_SERVICE
    this.region = options.region
    this.actions = { ...DNSPOD_TC3_ACTIONS, ...options.actions }
    this.fetch = options.fetch ?? defaultFetch()
    this.clock = options.clock ?? systemClock
    this.querier = options.querier ?? createSystemQuerier()
    this.recordLine = options.recordLine ?? DNSPOD_DEFAULT_RECORD_LINE
    this.minTtl = options.minTtl ?? DNSPOD_MIN_TTL_SECONDS
    this.maxTtl = options.maxTtl ?? DNSPOD_MAX_TTL_SECONDS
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
      if (keep.ttl !== effectiveTtl) {
        await this.modifyRecord(keep.recordId, rr, 'AAAA', value, effectiveTtl)
      }
      for (const duplicate of matching.slice(1)) await this.deleteRecord(duplicate.recordId, true)
      for (const other of others) await this.deleteRecord(other.recordId, true)
      return
    }

    const reuse = others[0]
    if (reuse !== undefined) {
      await this.modifyRecord(reuse.recordId, rr, 'AAAA', value, effectiveTtl)
      for (const other of others.slice(1)) await this.deleteRecord(other.recordId, true)
      return
    }

    try {
      await this.createRecord(rr, 'AAAA', value, effectiveTtl)
    } catch (error) {
      // Same race as the Aliyun adapter: adopt a record that appeared between
      // the read and the write instead of failing the address update.
      if (!isDnsProviderError(error) || error.code !== 'conflict') throw error
      const raced = await this.listRecords(rr, 'AAAA')
      // Only a value match is our record; anything else is unrelated state and
      // must not be overwritten/deleted by this call.
      const target = raced.find((record) => record.value.toLowerCase() === value.toLowerCase())
      if (target === undefined) throw error
      await this.modifyRecord(target.recordId, rr, 'AAAA', value, effectiveTtl)
      for (const stale of raced) {
        if (stale.recordId !== target.recordId) await this.deleteRecord(stale.recordId, true)
      }
    }
  }

  async deleteAaaa(fqdn: string): Promise<void> {
    const { rr } = splitFqdn(fqdn, this.baseDomain)
    const existing = await this.listRecords(rr, 'AAAA')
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

  /** `waitForTxt` with the observation attached (see the Aliyun adapter note). */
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

  /** TXT values published at `_acme-challenge.<fqdn>` (task action `RecordList`). */
  async describeDomainTxt(fqdn: string): Promise<string[]> {
    const { rr } = splitTxtOwner(fqdn, this.baseDomain)
    const records = await this.listRecords(rr, 'TXT')
    return records.map((record) => record.value)
  }

  /** Record lines the domain allows (task action `RecordLineList`). */
  async describeRecordLines(): Promise<DnspodRecordLine[]> {
    const response = await this.call<DnspodRecordLineListResponse>(this.actions.lines, {
      Domain: this.zone,
    })
    const lines: DnspodRecordLine[] = []
    for (const line of response.LineList ?? []) {
      if (typeof line.LineName !== 'string') continue
      lines.push({ lineName: line.LineName, lineId: String(line.LineId ?? '') })
    }
    return lines
  }

  private clampTtl(ttl: number): number {
    return clampTtl(ttl, this.minTtl, this.maxTtl)
  }

  private async call<T>(action: string, params: Readonly<Record<string, unknown>>): Promise<T> {
    const timestamp = unixSeconds(this.clock.now())
    const payload = JSON.stringify(params)
    const signed = signTc3({
      secretId: this.secretId,
      secretKey: this.secretKey,
      action,
      payload,
      timestamp,
      host: this.host,
      service: this.service,
    })

    const headers: Record<string, string> = {
      'content-type': TC3_CONTENT_TYPE,
      'x-tc-action': action,
      'x-tc-version': this.apiVersion,
      'x-tc-timestamp': String(timestamp),
      authorization: signed.authorization,
    }
    if (this.region !== undefined && this.region.length > 0) headers['x-tc-region'] = this.region

    let response: HttpResponseLike
    try {
      response = await this.fetch(this.endpoint, { method: 'POST', headers, body: payload })
    } catch (error) {
      throw new DnsProviderError(
        'internal',
        `DNSPod ${action} request failed: ${describeError(error)}`,
      )
    }
    const body = await response.text()
    // A gateway/proxy in front of the API answers with HTML or plain text (502,
    // 503, 429 …). Losing the status there would flatten every such outage to
    // `internal`, so fall back to the HTTP status mapping instead.
    let envelope: DnspodEnvelope
    try {
      envelope = JSON.parse(body) as DnspodEnvelope
    } catch {
      if (!response.ok) throw dnspodFailure({}, response.status)
      throw new DnsProviderError(
        'internal',
        `DNSPod ${action} returned a non-JSON response (HTTP ${response.status})`,
      )
    }
    if (envelope === null || typeof envelope !== 'object') {
      if (!response.ok) throw dnspodFailure({}, response.status)
      throw new DnsProviderError(
        'internal',
        `DNSPod ${action} returned a non-object JSON body (HTTP ${response.status})`,
      )
    }
    const payloadResponse = envelope.Response
    if (payloadResponse === undefined) {
      if (!response.ok) throw dnspodFailure({}, response.status)
      throw new DnsProviderError('internal', `DNSPod ${action} response is missing the Response envelope`)
    }
    if (payloadResponse.Error !== undefined) throw dnspodFailure(payloadResponse.Error, response.status)
    if (!response.ok) throw new DnsProviderError('internal', `DNSPod ${action} returned HTTP ${response.status}`)
    return payloadResponse as T
  }

  private async listRecords(rr: string, type: 'AAAA' | 'TXT'): Promise<DnspodRecord[]> {
    const records: DnspodRecord[] = []
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const response = await this.call<DnspodRecordListResponse>(this.actions.list, {
        Domain: this.zone,
        Subdomain: rr,
        RecordType: type,
        RecordLine: this.recordLine,
        Limit: LIST_LIMIT,
        Offset: page * LIST_LIMIT,
      })
      const batch = response.RecordList ?? []
      for (const record of batch) {
        if (record.RecordId === undefined || typeof record.Value !== 'string') continue
        if (typeof record.Type !== 'string' || record.Type.toUpperCase() !== type) continue
        const name = typeof record.Name === 'string' ? record.Name : rr
        // Defensive: never act on a record for another name, even if the API
        // ignores the Subdomain filter.
        if (name !== rr && !(rr === '' && name === '@')) continue
        records.push({
          recordId: String(record.RecordId),
          name,
          type: record.Type.toUpperCase(),
          value: record.Value,
          ttl: typeof record.TTL === 'number' ? record.TTL : 0,
        })
      }
      if (batch.length < LIST_LIMIT) break
    }
    return records
  }

  private async createRecord(rr: string, type: 'AAAA' | 'TXT', value: string, ttl: number): Promise<string> {
    const response = await this.call<{ RecordId?: number | string }>(this.actions.create, {
      Domain: this.zone,
      SubDomain: subdomain(rr),
      RecordType: type,
      RecordLine: this.recordLine,
      Value: value,
      TTL: ttl,
    })
    return response.RecordId === undefined ? '' : String(response.RecordId)
  }

  private async modifyRecord(
    recordId: string,
    rr: string,
    type: 'AAAA' | 'TXT',
    value: string,
    ttl: number,
  ): Promise<void> {
    await this.call<{ RecordId?: number | string }>(this.actions.modify, {
      Domain: this.zone,
      RecordId: numericRecordId(recordId),
      SubDomain: subdomain(rr),
      RecordType: type,
      RecordLine: this.recordLine,
      Value: value,
      TTL: ttl,
    })
  }

  private async deleteRecord(recordId: string, ignoreNotFound: boolean): Promise<void> {
    try {
      await this.call<unknown>(this.actions.delete, {
        Domain: this.zone,
        RecordId: numericRecordId(recordId),
      })
    } catch (error) {
      if (ignoreNotFound && isDnsProviderError(error) && error.code === 'not_found') return
      throw error
    }
  }

  /**
   * Replaces the TXT set in **two phases**: write first, delete second.
   *
   * Same reasoning as the Aliyun adapter: the old "delete extras, then write"
   * order leaves the owner name momentarily holding neither set, so a validator
   * reading in that window sees no record at all. Writing first keeps the
   * visible set a superset of both ends (old ∪ new) throughout the transition;
   * the trailing deletes then remove only values that are no longer wanted.
   *
   * **Single-writer constraint (CONTRACTS §11.4)**: `setTxt` is a replace
   * (覆盖) operation — one ACME order per host. Concurrent orders against the
   * same owner name are unsupported: the second `setTxt` deletes the first
   * order's value. This ordering narrows the window, it does not make concurrent
   * orders safe. `clearTxt` (`DnsChallengeWriter.cleanup`) keeps its old
   * semantics and still deletes every value.
   */
  private async replaceTxt(rr: string, target: readonly string[]): Promise<void> {
    const existing = await this.listRecords(rr, 'TXT')
    const wanted = new Set(target)
    const ttl = this.clampTtl(this.txtTtl)
    const kept = new Map<string, DnspodRecord>()
    const duplicates: DnspodRecord[] = []

    for (const record of existing) {
      if (!wanted.has(record.value)) continue // deleted in phase 2
      if (kept.has(record.value)) {
        duplicates.push(record)
        continue
      }
      kept.set(record.value, record)
    }

    // Phase 1 — every wanted value present at the target TTL.
    for (const value of target) {
      const current = kept.get(value)
      if (current !== undefined) {
        if (current.ttl !== ttl) await this.modifyRecord(current.recordId, rr, 'TXT', value, ttl)
        continue
      }
      try {
        await this.createRecord(rr, 'TXT', value, ttl)
      } catch (error) {
        if (!isDnsProviderError(error) || error.code !== 'conflict') throw error
        const raced = await this.listRecords(rr, 'TXT')
        if (!raced.some((record) => record.value === value)) throw error
      }
    }

    // Phase 2 — drop stale values and duplicates, only once writes are in place.
    for (const record of existing) {
      if (!wanted.has(record.value)) await this.deleteRecord(record.recordId, true)
    }
    for (const duplicate of duplicates) await this.deleteRecord(duplicate.recordId, true)
  }
}

/** DNSPod uses `@` for the zone apex. */
function subdomain(rr: string): string {
  return rr.length === 0 ? '@' : rr
}

/**
 * DNSPod's `RecordId` is an integer. Passing it back as the integer form keeps
 * the JSON body identical to what the documentation shows; a non-numeric id
 * (only possible with a custom gateway) is passed through as-is.
 */
function numericRecordId(recordId: string): number | string {
  if (!/^\d+$/.test(recordId)) return recordId
  const value = Number(recordId)
  return Number.isSafeInteger(value) ? value : recordId
}
