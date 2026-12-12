/**
 * Unified dsh-link API client.
 *
 * Rules that every call follows (docs/CONTRACTS.md §1):
 *   - `X-DshLink-Client: 1` on every request (CSRF guard for session/stepup writes);
 *   - `credentials: 'include'` so the session cookie is sent;
 *   - response bodies are validated with the `@dsh-link/shared` zod schemas;
 *   - failures throw `ApiError` with a contract error code and a Chinese message.
 *
 * Endpoint method/path come from the shared endpoint registry so the client cannot
 * drift from docs/CONTRACTS.md §2.
 */
import {
  ApiErrorSchema,
  AuthChallengeRequestSchema,
  AuthChallengeResponseSchema,
  AuthDeviceRequestSchema,
  AuthDeviceResponseSchema,
  AuthRecoverRequestSchema,
  AuthRecoverResponseSchema,
  BindingIdSchema,
  BootstrapCiphertextResponseSchema,
  BootstrapPublicKeyRequestSchema,
  DeviceHostsResponseSchema,
  DeviceMeResponseSchema,
  HealthResponseSchema,
  HostCodeApproveRequestSchema,
  HostCodeApproveResponseSchema,
  HostCodeDenyRequestSchema,
  HostCodeLookupRequestSchema,
  HostCodeLookupResponseSchema,
  InviteRedeemRequestSchema,
  InviteRedeemResponseSchema,
  NoContentSchema,
  PasskeyOptionsSchema,
  PasskeyVerifyRequestSchema,
  PasskeyVerifyResponseSchema,
  ProbeReportRequestSchema,
  RecoveryCodesRequestSchema,
  RecoveryCodesResponseSchema,
  findApiRoute,
  type ApiError as ApiErrorBody,
  type AuthChallengeResponse,
  type AuthDeviceRequest,
  type AuthDeviceResponse,
  type AuthRecoverRequest,
  type AuthRecoverResponse,
  type BootstrapCiphertextResponse,
  type BootstrapPublicKeyRequest,
  type DeviceHostSummary,
  type DeviceMeResponse,
  type ErrorCode,
  type HealthResponse,
  type HostCodeApproveResponse,
  type HostCodeLookupResponse,
  type InviteRedeemRequest,
  type InviteRedeemResponse,
  type PasskeyOptions,
  type PasskeyVerifyRequest,
  type PasskeyVerifyResponse,
  type ProbeReportRequest,
  type RecoveryCodesResponse,
} from '@dsh-link/shared'

export const API_CLIENT_HEADER = 'X-DshLink-Client'
export const API_CLIENT_HEADER_VALUE = '1'

/** Structural view of a zod schema: keeps zod out of this module's own types. */
export interface SchemaLike<T> {
  safeParse(value: unknown): { success: true; data: T } | { success: false; error: unknown }
}

export interface PasskeyOptionsEnvelope {
  readonly passkeyOptions: PasskeyOptions
}

/**
 * `PasskeyOptionsResponseSchema` in shared only describes creation options, while
 * `POST /v1/auth/passkey/options` returns request options (§2.1). Validate against the
 * union so both shapes are accepted.
 */
const PasskeyOptionsEnvelopeSchema: SchemaLike<PasskeyOptionsEnvelope> = {
  safeParse(value) {
    if (!isRecord(value)) {
      return {
        success: false,
        error: { issues: [{ path: [], message: '缺少 passkeyOptions 对象' }] },
      }
    }
    const parsed = PasskeyOptionsSchema.safeParse(value['passkeyOptions'])
    if (!parsed.success) return { success: false, error: parsed.error }
    return { success: true, data: { passkeyOptions: parsed.data } }
  },
}

/** Chinese text for every contract error code. */
export const ERROR_MESSAGES: Readonly<Record<ErrorCode, string>> = {
  invalid_request: '请求参数不正确，请检查后重试',
  unauthorized: '登录状态已失效，请重新登录',
  forbidden: '没有权限执行这个操作',
  not_found: '找不到对应的资源',
  conflict: '操作冲突，可能已被处理',
  rate_limited: '操作太频繁，请稍后再试',
  expired: '内容已过期，请重新获取',
  invalid_signature: '设备签名校验失败',
  invalid_invite: '邀请码无效或已被使用',
  probe_unavailable: '探测服务暂时不可用',
  internal: '服务器内部错误，请稍后再试',
}

export function messageForErrorCode(code: ErrorCode): string {
  return ERROR_MESSAGES[code]
}

export class ApiError extends Error {
  readonly code: ErrorCode
  readonly status: number
  readonly retryAfterSeconds: number | undefined
  readonly details: unknown

  constructor(
    code: ErrorCode,
    message: string,
    options: { status?: number; retryAfterSeconds?: number; details?: unknown } = {},
  ) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.status = options.status ?? 0
    this.retryAfterSeconds = options.retryAfterSeconds
    this.details = options.details
  }
}

export function isApiError(value: unknown): value is ApiError {
  return value instanceof ApiError
}

/** Turn any thrown value into a Chinese message suitable for the UI. */
export function describeError(error: unknown): string {
  if (isApiError(error)) return error.message
  if (typeof DOMException !== 'undefined' && error instanceof DOMException) {
    if (error.name === 'NotAllowedError' || error.name === 'AbortError') {
      return '操作已取消或超时，请重试'
    }
    if (error.name === 'InvalidStateError') {
      return '该 Passkey 已存在，请直接使用 Passkey 登录'
    }
    if (error.name === 'SecurityError') {
      return '浏览器安全策略拒绝了此操作，请确认通过 HTTPS 打开'
    }
  }
  if (error instanceof Error && error.message.trim() !== '') return error.message
  return '发生未知错误，请稍后重试'
}

/** `GET /v1/devices/me/hosts` entry plus the binding id the unbind UI needs. */
export interface HostSummaryView extends DeviceHostSummary {
  readonly bindingId?: string
}

/** `POST /v1/host-codes/lookup` result; `sourceIp` is displayed when the server sends it. */
export interface HostCodeLookupView extends HostCodeLookupResponse {
  readonly sourceIp?: string
}

export interface ApiClientOptions {
  /** Defaults to same origin; static pages are served under `/app/`. */
  readonly baseUrl?: string
  readonly fetchImpl?: typeof fetch
}

export interface AuthApi {
  redeemInvite(body: InviteRedeemRequest): Promise<InviteRedeemResponse>
  recoverDevice(body: AuthRecoverRequest): Promise<AuthRecoverResponse>
  requestChallenge(deviceId: string): Promise<AuthChallengeResponse>
  verifyDevice(body: AuthDeviceRequest): Promise<AuthDeviceResponse>
  getPasskeyOptions(deviceId: string): Promise<PasskeyOptionsEnvelope>
  verifyPasskey(body: PasskeyVerifyRequest): Promise<PasskeyVerifyResponse>
  requestRecoveryCodes(): Promise<RecoveryCodesResponse>
}

export interface ApiClient extends AuthApi {
  health(): Promise<HealthResponse>
  getDeviceMe(): Promise<DeviceMeResponse>
  listHosts(): Promise<HostSummaryView[]>
  lookupHostCode(hostCode: string): Promise<HostCodeLookupView>
  approveHostCode(codeId: string): Promise<HostCodeApproveResponse>
  denyHostCode(codeId: string): Promise<void>
  reportProbe(hostId: string, body: ProbeReportRequest): Promise<void>
  deleteBinding(bindingId: string): Promise<void>
  /** §16.4: register this device's RSA-OAEP public key for the token relay. */
  registerBootstrapKey(body: BootstrapPublicKeyRequest): Promise<void>
  /** §16.4: fetch the ciphertext the plugin stored for this device + host. */
  getBootstrapCiphertext(hostId: string): Promise<BootstrapCiphertextResponse>
}

interface Route {
  readonly method: string
  readonly path: string
}

/**
 * `POST /v1/auth/passkey/options` is in docs/CONTRACTS.md §2.1 but missing from the
 * shared endpoint registry (see the T5 report). Kept here until the registry is fixed.
 */
const LOCAL_ROUTES: Readonly<Record<string, Route>> = {
  'auth.passkey.options': { method: 'POST', path: '/v1/auth/passkey/options' },
}

function resolveRoute(id: string): Route {
  const registered = findApiRoute(id)
  if (registered !== undefined) return { method: registered.method, path: registered.path }
  const local = LOCAL_ROUTES[id]
  if (local !== undefined) return local
  throw new ApiError('internal', `客户端缺少端点定义：${id}`)
}

/**
 * `<api base>/v1/hosts/<hostId>/ca.pem` (§15.3) — the root certificate the phone
 * installs once. Same-origin by default, exactly like every other API call, so the
 * page never hardcodes a hostname; `baseUrl` is only for tests and proxies.
 */
export function hostCaPemUrl(hostId: string, baseUrl = ''): string {
  const route = resolveRoute('hosts.ca.get')
  return `${baseUrl.replace(/\/+$/, '')}${fillPath(route.path, { id: hostId })}`
}

function fillPath(template: string, params: Readonly<Record<string, string>> | undefined): string {
  let path = template
  for (const [name, value] of Object.entries(params ?? {})) {
    path = path.replace(`{${name}}`, encodeURIComponent(value))
  }
  if (/\{[a-zA-Z]+\}/.test(path)) {
    throw new ApiError('internal', `端点路径参数缺失：${template}`)
  }
  return path
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

interface IssueLike {
  readonly path?: readonly (string | number)[]
  readonly message?: string
}

function describeIssues(error: unknown): string {
  if (!isRecord(error)) return ''
  const issues = error['issues']
  if (!Array.isArray(issues) || issues.length === 0) return ''
  const first = issues[0] as IssueLike
  const location = Array.isArray(first.path) ? first.path.join('.') : ''
  const message = typeof first.message === 'string' ? first.message : ''
  if (location === '') return message
  return `${location}: ${message}`
}

const STATUS_FALLBACK_CODES: Readonly<Record<number, ErrorCode>> = {
  400: 'invalid_request',
  401: 'unauthorized',
  403: 'forbidden',
  404: 'not_found',
  409: 'conflict',
  410: 'expired',
  422: 'invalid_request',
  429: 'rate_limited',
  500: 'internal',
  502: 'internal',
  503: 'internal',
  504: 'internal',
}

function parseRetryAfter(response: Response): number | undefined {
  const raw = response.headers.get('Retry-After')
  if (raw === null) return undefined
  const seconds = Number(raw.trim())
  return Number.isFinite(seconds) && seconds >= 0 ? Math.ceil(seconds) : undefined
}

async function readJsonBody(response: Response): Promise<{ ok: true; value: unknown } | { ok: false }> {
  const text = await response.text()
  if (text.trim() === '') return { ok: true, value: undefined }
  try {
    return { ok: true, value: JSON.parse(text) as unknown }
  } catch {
    return { ok: false }
  }
}

async function toApiError(response: Response, path: string): Promise<ApiError> {
  const parsed = await readJsonBody(response)
  let body: ApiErrorBody | undefined
  if (parsed.ok && parsed.value !== undefined) {
    const errorBody = ApiErrorSchema.safeParse(parsed.value)
    if (errorBody.success) body = errorBody.data
  }
  const code = body?.error.code ?? STATUS_FALLBACK_CODES[response.status] ?? 'internal'
  const retryAfterSeconds = code === 'rate_limited' ? parseRetryAfter(response) : undefined
  const base = messageForErrorCode(code)
  const message =
    retryAfterSeconds === undefined ? base : `${base}（约 ${String(retryAfterSeconds)} 秒后可重试）`
  return new ApiError(code, message, {
    status: response.status,
    retryAfterSeconds,
    details: { path, serverMessage: body?.error.message, details: body?.error.details },
  })
}

interface RequestSpec<T> {
  readonly id: string
  readonly pathParams?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly requestSchema?: SchemaLike<unknown>
  readonly responseSchema: SchemaLike<T>
}

export function createApiClient(options: ApiClientOptions = {}): ApiClient {
  const baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '')
  const fetchImpl: typeof fetch = options.fetchImpl ?? ((input, init) => fetch(input, init))

  async function send<T>(spec: RequestSpec<T>): Promise<{ data: T; raw: unknown }> {
    const route = resolveRoute(spec.id)
    const path = fillPath(route.path, spec.pathParams)

    if (spec.body !== undefined && spec.requestSchema !== undefined) {
      const validated = spec.requestSchema.safeParse(spec.body)
      if (!validated.success) {
        throw new ApiError('invalid_request', '请求参数不合法，已取消本次操作', {
          details: describeIssues(validated.error),
        })
      }
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      [API_CLIENT_HEADER]: API_CLIENT_HEADER_VALUE,
    }
    let payload: string | undefined
    if (spec.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      payload = JSON.stringify(spec.body)
    }

    let response: Response
    try {
      response = await fetchImpl(`${baseUrl}${path}`, {
        method: route.method,
        headers,
        credentials: 'include',
        cache: 'no-store',
        body: payload,
      })
    } catch (cause) {
      throw new ApiError('internal', '无法连接服务器，请检查网络后重试', { details: cause })
    }

    if (!response.ok) throw await toApiError(response, path)

    if (response.status === 204) {
      const parsed = spec.responseSchema.safeParse(undefined)
      if (!parsed.success) {
        throw new ApiError('internal', '服务器返回的数据格式不正确', {
          status: 204,
          details: describeIssues(parsed.error),
        })
      }
      return { data: parsed.data, raw: undefined }
    }

    const text = await readJsonBody(response)
    if (!text.ok) {
      throw new ApiError('internal', '服务器返回的数据格式不正确', { status: response.status })
    }
    const parsed = spec.responseSchema.safeParse(text.value)
    if (!parsed.success) {
      throw new ApiError('internal', '服务器返回的数据格式不正确', {
        status: response.status,
        details: describeIssues(parsed.error),
      })
    }
    return { data: parsed.data, raw: text.value }
  }

  return {
    async health() {
      const result = await send({ id: 'healthz', responseSchema: HealthResponseSchema })
      return result.data
    },

    async redeemInvite(body) {
      const result = await send({
        id: 'invites.redeem',
        body,
        requestSchema: InviteRedeemRequestSchema,
        responseSchema: InviteRedeemResponseSchema,
      })
      return result.data
    },

    async recoverDevice(body) {
      const result = await send({
        id: 'auth.recover',
        body,
        requestSchema: AuthRecoverRequestSchema,
        responseSchema: AuthRecoverResponseSchema,
      })
      return result.data
    },

    async requestChallenge(deviceId) {
      const result = await send({
        id: 'auth.challenge',
        body: { deviceId },
        requestSchema: AuthChallengeRequestSchema,
        responseSchema: AuthChallengeResponseSchema,
      })
      return result.data
    },

    async verifyDevice(body) {
      const result = await send({
        id: 'auth.device',
        body,
        requestSchema: AuthDeviceRequestSchema,
        responseSchema: AuthDeviceResponseSchema,
      })
      return result.data
    },

    async getPasskeyOptions(deviceId) {
      const result = await send({
        id: 'auth.passkey.options',
        body: { deviceId },
        responseSchema: PasskeyOptionsEnvelopeSchema,
      })
      return result.data
    },

    async verifyPasskey(body) {
      const result = await send({
        id: 'auth.passkey.verify',
        body,
        requestSchema: PasskeyVerifyRequestSchema,
        responseSchema: PasskeyVerifyResponseSchema,
      })
      return result.data
    },

    async requestRecoveryCodes() {
      const result = await send({
        id: 'devices.me.recovery-codes',
        body: {},
        requestSchema: RecoveryCodesRequestSchema,
        responseSchema: RecoveryCodesResponseSchema,
      })
      return result.data
    },

    async getDeviceMe() {
      const result = await send({ id: 'devices.me.get', responseSchema: DeviceMeResponseSchema })
      return result.data
    },

    async listHosts() {
      const result = await send({ id: 'devices.me.hosts', responseSchema: DeviceHostsResponseSchema })
      const rawHosts = isRecord(result.raw) && Array.isArray(result.raw['hosts']) ? result.raw['hosts'] : []
      return result.data.hosts.map((host, index) => {
        const entry = rawHosts[index]
        const bindingId = isRecord(entry) ? entry['bindingId'] : undefined
        const parsedBindingId = BindingIdSchema.safeParse(bindingId)
        return parsedBindingId.success ? { ...host, bindingId: parsedBindingId.data } : host
      })
    },

    async lookupHostCode(hostCode) {
      const result = await send({
        id: 'host-codes.lookup',
        body: { hostCode },
        requestSchema: HostCodeLookupRequestSchema,
        responseSchema: HostCodeLookupResponseSchema,
      })
      const raw = result.raw
      const sourceIp = isRecord(raw) && typeof raw['sourceIp'] === 'string' ? raw['sourceIp'] : undefined
      return sourceIp === undefined ? result.data : { ...result.data, sourceIp }
    },

    async approveHostCode(codeId) {
      const result = await send({
        id: 'host-codes.approve',
        pathParams: { codeId },
        body: {},
        requestSchema: HostCodeApproveRequestSchema,
        responseSchema: HostCodeApproveResponseSchema,
      })
      return result.data
    },

    async denyHostCode(codeId) {
      await send({
        id: 'host-codes.deny',
        pathParams: { codeId },
        body: {},
        requestSchema: HostCodeDenyRequestSchema,
        responseSchema: NoContentSchema,
      })
    },

    async reportProbe(hostId, body) {
      await send({
        id: 'hosts.probe-report',
        pathParams: { hostId },
        body,
        requestSchema: ProbeReportRequestSchema,
        responseSchema: NoContentSchema,
      })
    },

    async deleteBinding(bindingId) {
      await send({
        id: 'bindings.delete',
        pathParams: { bindingId },
        responseSchema: NoContentSchema,
      })
    },

    async registerBootstrapKey(body) {
      await send({
        id: 'devices.me.bootstrap-key',
        body,
        requestSchema: BootstrapPublicKeyRequestSchema,
        responseSchema: NoContentSchema,
      })
    },

    async getBootstrapCiphertext(hostId) {
      const result = await send({
        id: 'hosts.bootstrap.get',
        pathParams: { id: hostId },
        responseSchema: BootstrapCiphertextResponseSchema,
      })
      return result.data
    },
  }
}
