# dsh-remote-pwa 契约（API / 数据 / 端口 / 状态机）

> 所有子代理以此为准。改动契约必须先改本文件并通知 lead。
> 约定：时间一律 ISO-8601 UTC 字符串；错误响应统一 `{ error: { code, message, details? } }`；所有请求/响应体由 `@dsh-link/shared` 的 zod schema 校验。

## 1. 通用约定

- 基础路径 `/v1`；`GET /v1/healthz` → `{ ok: true, version }`。
- **鉴权方式**
  - `none`：无需凭据（均按 IP 限流）
  - `session`：设备会话 cookie `dshlink_session`（HttpOnly、SameSite=Lax、Secure、Path=/；服务端存哈希；绝对有效期 7 天）
  - `bearer`：主机设备令牌 `Authorization: Bearer <token>`
  - `stepup`：`session` 且最近 5 分钟内完成过 Passkey 断言
- **CSRF**：所有 `session`/`stepup` 的写请求必须带 `X-DshLink-Client: 1`，且 `Origin` 与服务同源，否则 403。
- **限流**（超出返回 429 + `Retry-After`）：邀请码兑换 10 次/小时/IP；挑战 60 次/小时/IP；主机码申请 20 次/小时/IP；主机码轮询最短间隔 2 秒；地址上报 6 次/分钟/主机。
- **错误码**：`invalid_request`、`unauthorized`、`forbidden`、`not_found`、`conflict`、`rate_limited`、`expired`、`invalid_signature`、`invalid_invite`、`probe_unavailable`、`internal`。

## 2. 服务端 API

### 2.1 身份（设备即主体）

| 方法与路径 | 鉴权 | 请求体 | 响应 |
|---|---|---|---|
| POST `/v1/invites/redeem` | none | `{ inviteCode, deviceName, publicKeyJwk, platform }` | `{ deviceId, challenge, expiresAt }` |
| POST `/v1/auth/challenge` | none | `{ deviceId }` | `{ challenge, expiresAt }` |
| POST `/v1/auth/device` | none | `{ deviceId, challenge, signature }` | `{ passkeyRequired: true, passkeyOptions }`（不建会话） |
| POST `/v1/auth/passkey/verify` | none | `{ deviceId, challenge, attestation }`（设备尚无 Passkey：注册）<br>`{ deviceId, challenge, assertion }`（已有 Passkey：验证） | **200** `{ sessionExpiresAt }` + `Set-Cookie` |
| POST `/v1/auth/passkey/options` | none | `{ deviceId }` | `{ passkeyOptions }`（登录用**请求选项**；首次注册的创建选项由 `/v1/auth/device` 返回） |
| POST `/v1/devices/me/passkeys/options` | session | — | WebAuthn 创建选项 |
| POST `/v1/devices/me/passkeys` | session | `{ attestation }` | `{ passkeyId }` |
| POST `/v1/devices/me/recovery-codes` | stepup | — | `{ codes: string[] }`（仅此一次明文） |
| POST `/v1/auth/recover` | none | `{ recoveryCode, deviceName, publicKeyJwk, platform }` | `{ deviceId, challenge, expiresAt }`（**同一 `deviceId` 轮换公钥**，撤销全部会话与 Passkey，**保留绑定**；随后走首次登录流程） |
| DELETE `/v1/devices/me` | stepup | — | 204（撤销设备、全部会话与绑定） |
| GET `/v1/devices/me` | session | — | `{ deviceId, name, platform, passkeys: n, hasRecoveryCodes }` |

- 设备密钥：ECDSA P-256（`alg: ES256`），`publicKeyJwk` 为 JWK（`kty=EC, crv=P-256, x, y`）；签名对挑战字符串的 UTF-8 字节做 ECDSA-SHA256，返回 base64url。
- 挑战：256 位随机，5 分钟有效，**单次使用**，按 `deviceId` 绑定。
- 邀请码：128 位随机，base32 分组显示，服务器只存 SHA-256；单次使用、可设过期与备注；兑换时写入 `devices` 并作废。

### 2.2 主机绑定（主机码）

| 方法与路径 | 鉴权 | 请求体 | 响应 |
|---|---|---|---|
| POST `/v1/host-codes` | none | `{ hostName?, clientVersion? }` | `{ codeId, hostSecret, hostCode, verificationUri, expiresAt, pollIntervalMs }` |
| POST `/v1/host-codes/lookup` | session | `{ hostCode }` | `{ codeId, hostName, expiresAt, status }` |
| POST `/v1/host-codes/{codeId}/approve` | session | `{}` | `{ hostId, subdomain, fqdn }` |
| POST `/v1/host-codes/{codeId}/deny` | session | `{}` | 204 |
| POST `/v1/host-codes/{codeId}/token` | none | `{ hostSecret }` | 202 `{ status: 'pending' }` / 200 `{ status: 'claimed', hostId, subdomain, fqdn, deviceToken }` / 403 denied / 410 expired |
| POST `/v1/hosts/{id}/host-codes` | bearer | `{}` | `{ codeId, hostCode, verificationUri, expiresAt }`（已登记主机加绑另一部手机） |

- **码字母表**（T0 已实现，写死）：32 符号 `23456789ABCDEFGHJKLMNOPQRSTVWXYZ`（不含 `0/1/I/U`），生成码不含歧义字符；归一化折叠大小写、`-_.`/空白分隔符，`0→O`、`1/i/l→L`。
- `inviteCode`：128 位 = **26 符号**，展示分组 `XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`。
- `hostCode`：8 符号，仅用于手机确认；`hostSecret`：256 位随机，轮询时证明持有，服务器只存哈希。
- 有效期 5 分钟；同一 `codeId` 只能批准一次；令牌在首次成功轮询时一次性返回。
- 已登记主机加绑（`/v1/hosts/{id}/host-codes`）：批准后只新增绑定，**不重新签发令牌**。
- 子域名：6 符号小写，在 `DSH_BASE_DOMAIN` 下唯一；`fqdn = <subdomain>.<DSH_BASE_DOMAIN>`。

### 2.3 主机运行

| 方法与路径 | 鉴权 | 请求体 | 响应 |
|---|---|---|---|
| PUT `/v1/hosts/{id}/address` | bearer | `{ ipv6, port }` | `{ changed, fqdn, ttl, dnsUpdatedAt }` |
| GET `/v1/hosts/{id}/status` | bearer | — | `HostStatus` |
| PUT `/v1/hosts/{id}/acme-challenge` | bearer | `{ values: string[] }` | `{ visible: true, nameservers: string[] }` |
| DELETE `/v1/hosts/{id}/acme-challenge` | bearer | — | 204 |
| PUT `/v1/hosts/{id}/certificate` | bearer | `{ notBefore, notAfter }` | 204 |
| POST `/v1/hosts/{id}/probe` | bearer | — | `ProbeResult` |
| GET `/v1/hosts/{id}/bindings` | bearer | — | `{ bindings: [{ bindingId, deviceName, platform, boundAt }] }` |
| DELETE `/v1/hosts/{id}/bindings/{bindingId}` | bearer | — | 204（主机侧移除一条绑定） |
| POST `/v1/hosts/{hostId}/probe-report` | session（须有该主机绑定） | `{ reachable: boolean, latencyMs? }` | 204（写入手机端自检结果） |
| DELETE `/v1/hosts/{id}` | bearer 或 session（有绑定） | — | 204（删 DNS 记录、吊销令牌） |

`HostStatus = { hostId, subdomain, fqdn, ipv6, port, lastSeenAt, certNotBefore, certNotAfter, probe: ProbeResult | null, bindings: number }`（未上报地址/证书前，`ipv6`/`port`/`lastSeenAt`/`certNotBefore`/`certNotAfter` 均为 `null`；`DeviceHostSummary.port`、`HostCodeLookupResponse.hostName`、管理端 invite `expiresAt` 同为可空）
`ProbeResult = { status: 'reachable' | 'unreachable' | 'unavailable', latencyMs?, reason?, checkedAt, source: 'prober' | 'phone' }`

- 地址校验：必须是**全局单播**（2000::/3），拒绝回环、链路本地、ULA、多播、文档前缀、未指定地址；写入前归一化为 RFC 5952。
- 同值上报幂等（`changed: false`，仍刷新 `last_seen_at`）。
- 令牌作用域：**只能操作自己 `hostId` 的资源**，跨主机一律 404。

### 2.4 手机端

| 方法与路径 | 鉴权 | 响应 |
|---|---|---|
| GET `/v1/devices/me/hosts` | session | `{ hosts: [{ hostId, fqdn, port, online, lastSeenAt, certNotAfter, probe }] }` |
| DELETE `/v1/bindings/{bindingId}` | session | 204（仅删记录，见架构 §6） |

### 2.5 管理端（`Authorization: Bearer <ADMIN_TOKEN>`，仅 CLI / 运维使用，不暴露页面）

| 方法与路径 | 请求体 | 响应 |
|---|---|---|
| POST `/v1/admin/invites` | `{ label?, expiresInHours? }` | `{ inviteId, inviteCode, expiresAt }`（明文仅此一次） |
| GET `/v1/admin/invites` | — | `{ invites: [{ inviteId, label, status, expiresAt, usedAt, usedByDevice }] }`（`status: active | used | expired | revoked`，派生值） |
| DELETE `/v1/admin/invites/{inviteId}` | — | 204（未使用的作废） |
| GET `/v1/admin/hosts` | — | `{ hosts: [HostStatus] }` |
| DELETE `/v1/admin/hosts/{id}` | — | 204（删 DNS、吊销令牌、撤销全部绑定） |

## 3. 数据模型（PostgreSQL）

```sql
invites        (id uuid pk, code_hash text unique, label text, expires_at timestamptz, used_at timestamptz, used_by_device uuid, created_at)
devices        (id uuid pk, public_key_jwk jsonb unique, name text, platform text, status text check in ('active','revoked'), created_at, last_seen_at)
passkeys       (id uuid pk, device_id uuid fk, credential_id text unique, public_key bytea, counter bigint, transports text[], created_at)
recovery_codes (id uuid pk, device_id uuid fk, code_hash text, used_at timestamptz)
challenges     (id uuid pk, device_id uuid, challenge text, expires_at timestamptz, used_at timestamptz)
sessions       (id uuid pk, token_hash text unique, device_id uuid fk, stepup_at timestamptz, expires_at timestamptz, created_at)
hosts          (id uuid pk, subdomain text unique, fqdn text, token_hash text, ipv6 inet, port int, last_seen_at timestamptz,
                cert_not_before timestamptz, cert_not_after timestamptz, probe_status jsonb, created_at, deleted_at timestamptz)
host_codes     (id uuid pk, code_hash text unique, host_secret_hash text, host_name text,
                status text check in ('pending','approved','denied','expired','claimed'), device_id uuid, host_id uuid,
                expires_at timestamptz, source_ip inet, created_at)
bindings       (id uuid pk, device_id uuid fk, host_id uuid fk, bound_at timestamptz, revoked_at timestamptz,
                unique (device_id, host_id) where revoked_at is null)
acme_challenges(host_id uuid fk, value text, created_at timestamptz, primary key (host_id, value))
audit_log      (id bigserial pk, actor_kind text, actor_id uuid, host_id uuid, action text, detail jsonb, source_ip inet, created_at)
```

审计动作（`action`）：`invite.redeem`、`device.register`、`device.recover`、`device.revoke`、`session.create`、`passkey.create`、`host_code.create`、`host_code.approve`、`host_code.deny`、`host.token_issue`、`host.address_change`、`host.acme_txt_set`、`host.acme_txt_clear`、`host.cert_update`、`host.probe`、`host.delete`、`binding.create`、`binding.revoke`。

## 4. 端口（`@dsh-link/shared`）

```ts
export interface DnsProvider {
  readonly name: string
  upsertAaaa(fqdn: string, ipv6: string, ttl: number): Promise<void>
  deleteAaaa(fqdn: string): Promise<void>
  setTxt(fqdn: string, values: string[]): Promise<void>   // _acme-challenge.<fqdn>
  clearTxt(fqdn: string): Promise<void>
  /** 直查权威 NS；全部值可见返回 true */
  waitForTxt(fqdn: string, values: string[], timeoutMs: number): Promise<boolean>
}
export interface Prober { probe(target: { ipv6: string; port: number; servername: string }): Promise<ProbeResult> }
export interface DnsChallengeWriter { present(values: string[]): Promise<void>; cleanup(): Promise<void> }
export interface CertMaterial { certPem: string; keyPem: string; chainPem?: string; notBefore: Date; notAfter: Date }
export interface AcmeClient { ensureCertificate(domain: string, dns: DnsChallengeWriter, opts: { renewBeforeDays: number }): Promise<CertMaterial> }
export interface ListenerConfig { host: string; port: number; certFile?: string; keyFile?: string; publicUrl?: string; trustedHosts: string[] }
export interface DshAdapter {
  readListenerConfig(): Promise<ListenerConfig>
  applyListenerConfig(next: ListenerConfig): Promise<void>          // 只重载受影响的三行，保留各行其他键
  revokeAllRemoteSessions(): Promise<void>                          // 方案 II 的「撤销全部设备登录」
}
export type NetAddress = { interface: string; address: string; family: 'IPv4' | 'IPv6'; temporary: boolean; deprecated: boolean; prefixLength: number }
export interface NetworkSource { listAddresses(): Promise<NetAddress[]> }
export interface Clock { now(): number; sleep(ms: number, signal?: AbortSignal): Promise<void> }
export interface Logger { debug(m: string, ...a: unknown[]): void; info(m: string, ...a: unknown[]): void; warn(m: string, ...a: unknown[]): void; error(m: string, ...a: unknown[]): void }
```

## 5. 插件状态机（`dsh-link` Host 半边）

状态：`unbound` → `awaiting_approval` → `bound` → `issuing_cert` → `ready`
降级（不覆盖 `ready` 的已生效配置，只在卡片上显示）：`no_ipv6`、`dns_error`、`acme_error`、`server_unreachable`、`revoked`。允许的回退：`awaiting_approval|bound|issuing_cert|ready → unbound`（撤销/解绑）；`revoked` 仅作降级原因

| 触发 | 动作 |
|---|---|
| 启动 | 读状态目录；无令牌 → `unbound`；有令牌 → 校验并进入 `bound` |
| 点「绑定手机」 | 申请主机码 → `awaiting_approval` → 轮询（2 秒起，指数退避至 10 秒） |
| 拿到令牌 | 持久化（0600）→ 选地址 → 上报 → `issuing_cert` |
| ACME 成功 | 写证书 → 应用三行配置 → `ready` |
| 地址变化 | 连续两次读到相同新地址才处理：先 DNS，再改 `webserver.host` |
| 证书 < 30 天到期 | 续期（优先 ARI）→ 写新证书 → 重载 `webserver` 行 |
| 心跳失败 | 指数退避（1s→2s→…→最大 5 分钟），不影响已连上的手机 |
| 无可用公网 IPv6 | 保持原配置，显示 `no_ipv6` |

状态目录：`$DSH_HOME/dsh-link/`（目录 0700，文件 0600）：`state.json`、`host-token`、`acme-account-key.pem`、`cert.pem`、`key.pem`。

## 6. 插件配置（DSH Config schema）

取值范围（T0 已实现）：`port=3080(1..65535)`、`interface='auto'`、`addressPollSec=60(10..3600)`、`renewBeforeDays=30(1..90)`，`server` 必填。

```yaml
- name: dsh-link
  config:
    server: https://api.example.com   # 登记服务根地址
    port: 3080                        # 对外监听端口
    interface: auto                   # 或指定网卡名
    addressPollSec: 60
    renewBeforeDays: 30
```

## 7. 环境变量（server）

`PORT`、`DSH_BASE_DOMAIN`（如 `dsh.example.com`）、`DATABASE_URL`、`DNS_PROVIDER`（`aliyun` | `dnspod` | `fake`）、`ALIYUN_ACCESS_KEY_ID`/`ALIYUN_ACCESS_KEY_SECRET`、`DNSPOD_SECRET_ID`/`DNSPOD_SECRET_KEY`、`PROBER_URL`（可选；未设置时服务器**直接探测** `direct`，服务器有 IPv6 出网）、`RP_ID`（WebAuthn，默认为 API 域名）、`ADMIN_TOKEN`（管理端 Bearer）、`LOG_LEVEL`。

服务器静态托管 `@dsh-link/web/dist` 于 `/app/`，`GET /` 重定向到 `/app/`；HTML 响应带 CSP（`default-src 'self'`、`script-src 'self'`、无 `unsafe-inline`）。

## 8. 对任务单的勘误（T0 评审后）

- T2/T3/T5/T6/T7 允许修改**各自包的 `package.json`**（添加业务依赖），但不得改其他包或根配置。
- `eslint.config.js`、`pnpm-lock.yaml` 归 T0 所有；其余任务不得改动。
- `.pnpm-store/` 已入 `.gitignore`；`scripts/rig/**` 被 eslint 忽略（T1 遗留脚本非业务代码）。
- ⚠️ DSH 自带 Node 是 hardened-runtime 签名，无法 dlopen npm 原生模块；根 devDependencies 的 `@rolldown/binding-wasm32-wasi` 是 vitest 运行所必需，**不得移除**（换普通 Node 后才可移除）。

## 9. T2 评审裁决（契约补充）

1. `audit_log.actor_id`：主机侧动作（如 `host.token_issue`）取 `actor_id = hostId`、`actor_kind='host'`；账号侧动作取 deviceId。✅ 按 T2 实现。
2. `host_codes.status` 5 值枚举以 §3 为准：`approved` = 已批准未领取，首次领取转 `claimed`。✅ 按 T2 实现。
3. `/v1/hosts/{id}/host-codes`（加绑）响应**不含 hostSecret**（该路径无轮询）；`host_secret_hash` 照常入库。✅ 按 T2 实现。
4. **设备令牌时序（裁决）**：批准时生成候选令牌并只存哈希；首次成功轮询领取时**再生成正式令牌、轮换哈希、一次性返回明文**（候选作废）。哈希不可逆，故"批准即确定"不成立——以领取时为准。✅ 按 T2 实现，但需补一条测试：批准后 60 秒内两次领取，第二次被拒。
5. 限流统一在领域层（`RateLimiter` 端口），路由层只提供 key（IP / hostId）。✅ 按 T2 实现。
6. 域名错误映射：`DomainError` → HTTP 状态由 T4 按契约 §1 错误码表统一映射（`expired`→410、`forbidden`→403、`not_found`→404、`rate_limited`→429、其余 400/401 按语义）；非 `DomainError` → 500 `internal`，不泄漏原始 message。

## 10. T6 评审裁决（契约补充）

1. 插件状态目录增加 `state.json` 内容字段：`host: {hostId, subdomain, fqdn}`、`acmeAccountUrl`、`certificate`。✅ 认可。
2. `revoked` 语义：撤销时清令牌 → 回 `unbound`，并标记降级原因 `revoked`（卡片显示）。✅ 认可。
3. 新增降级原因 `config_error`（`applyListenerConfig` 抛错时），替代 T6 暂用的 `server_unreachable`——T7 实现时用 `config_error`。
4. 心跳 = `GET /v1/hosts/{id}/status`（bearer），退避 1→2→…→300s，成功重置。✅ 认可。
5. 地址上报 429：`Retry-After` ≤60s 内联等待重试，超限报 `rate_limited`。✅ 认可。
6. ARI：`acme-client@5.4.0` 无 renewalInfo → 续期仅按 `renewBeforeDays` 阈值（`<` 严格）；升级 acme-client 时启用 ARI（`ACME_ARI_SUPPORTED` 改点）。✅ 认可，已记录风险。

## 11. T3 评审裁决（契约补充）

1. **DNSPod 采用真实 API 3.0**：`https://dnspod.tencentcloudapi.com`、`X-TC-Version=2021-03-23`、`CreateRecord/ModifyRecord/DeleteRecord/DescribeRecordList/DescribeRecordLineList`（任务单原写的 `dnsapi.cn`/`3.0.10` 是 v2 老接口，作废）。适配器保留 `actions`/`DNSPOD_API_HOST`/`DNSPOD_API_VERSION` 覆盖能力。
2. **TTL 下限**：实现 `minTtl`（默认 600，可配 60），幂等比较用钳制后的 TTL；契约目标仍为 60，免费套餐受限为 600（部署文档注明）。
3. `waitForTxt(fqdn)`：自动加 `_acme-challenge.` 前缀，已带前缀则直通。
4. `setTxt` 为**覆盖**语义；wildcard + apex 同 owner 冲突由「每主机单订单」使用方式规避（不支持并发订单）。
5. 新增适配器扩展方法 `waitForTxtReport(): { visible, nameservers, perNameserver, missing }`（两个真实实现与 fake 均有），T4 用于日志与诊断；`DnsProvider.waitForTxt` 主端口签名不变。
6. `DNS_PROVIDER` 缺失或未知 → 启动时抛 `invalid_request`（fail-fast），禁止静默回落 `fake`。
7. DNS 错误复用 §1 `ErrorCode`，未映射 → `internal`；不引入单独错误词汇表。
8. 阿里云无 `DescribeDomainTxt` action，方法名 `describeDomainTxt()` 实际映射 `DescribeDomainRecords + TypeKeyWord=TXT`。
9. fake 适配器只校验 IPv6 格式（便于 e2e 用文档前缀）；生产适配器强制全局单播——e2e（T8）须知悉此行为差异。
10. 待真实凭据联调清单见 T3 回执（9 条），记入 `docs/STATUS.md`。

## 12. T5/T2 评审裁决（契约补充）

1. shared `API_ROUTES` 补 `/v1/auth/passkey/options`（request `{deviceId}`，response 为**请求选项**）；`PasskeyOptionsResponseSchema` 只指创建选项，请求选项用 `PasskeyOptionsSchema` 联合。—— T4 装配时以此为准；shared 由 T4 补丁一并修。
2. **`PasskeyVerifyRequest.challenge` = WebAuthn 挑战**；设备签名的单次挑战消费发生在 `/v1/auth/device`。T4 按此实现。
3. `DeviceHostSummary` 增加可选 `bindingId`；`HostCodeLookupResponse` 增加可选 `sourceIp`。—— T4 返回体带上；客户端宽松读取兼容。
4. **CSP**：`/app/` 响应头 `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' https: http:`（自检需跨源 fetch 到任意 `https://fqdn:port`；HTTP 主机地址也放行）。仍是静态头，无 `unsafe-inline`。
5. **静态路由**：`/app/` → `index.html`；`/app/bind` → `bind.html`；`/app/hosts` → `hosts.html`；`/app/host` → `host.html`（query 原样保留）。
6. **step-up**：首次 Passkey attestation 注册（`/v1/auth/passkey/verify` 的 attestation 分支）成功后即计入 `stepup_at`；`/v1/devices/me/recovery-codes` 在注册后立即可用。恢复码生成 10 个，格式 26 符号码同款分组（`XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`），归一化同邀请码。
7. **再次登录主路径** = `/v1/auth/device`（返回创建或请求选项的联合）；`/v1/auth/passkey/options` 是登录请求选项的专用端点。
8. `device.register` 审计：并入 `invite.redeem`（同一动作），不再单写；T2 的 gap 用例保留（若未来拆分动作会主动失败提醒）。
9. T4 装配必须传入 `rateLimiter`（生产 `RepositoryRateLimiter`）；未传则启动失败（fail-fast），防止限流静默失效。

## 13. T7 评审裁决（契约补充）

1. `config_error` **已在 shared**（T6 修复提交 `61e8da5`：`DEGRADATION_REASONS` 增 `config_error`，core 已用之）。T7 直接使用。
2. **插件 Remote 方法改用 Fetch 路由**（替代 `TypertRemoteService`）：`ctx.connection.fetch.register()` 注册 5 条精确路由 `POST /api/dshLink/{status|bind|unbind|revokeAllDevices|probe}`，裸 JSON 请求/响应，框架强制 owner（非 owner 403）。理由：仓库外插件 import `@deepseek-ai/dsh-typert-protocol` 会引入第二份 cordis 副本，且 Typert 需要 codegen 产物不可手养。curl 与卡片同路径。
3. **路由注册自愈**：`connection`/`webserver` 行会被本插件改写 → 插件不得 `inject` 它们；Fetch 路由注册在 Connection 实例上，行重载会丢注册 → 每次 `edit()` 后 + 30s 周期性检查重建（instance 变化即重装）。
4. `revokeAllRemoteSessions`：改写凭据记录后尝试用 `edit(entry, c=>c)` 触发 remote-connection 行重载；若实测无效则降级为「卡片提示用户重启 DSH」并在返回中注明。
5. remote-connection 行按 `entry.options.name === '@deepseek-ai/dsh-client-remote-connection'` 查找（不硬编码 id）。

## 14. T4 评审裁决（契约补充）

1. **环境变量（§7 修订）**：新增必需 `PUBLIC_URL`（verificationUri/WebAuthn origin/CSRF 同源）、`SESSION_SECRET`（≥32 字符）；可选 `TRUST_PROXY`（默认 false，反代部署须置 1）、`WEB_DIST`、`ACME_TXT_WAIT_MS`、`DNS_TTL`、`RP_NAME`、`HOST`。
2. **T2 缺口由路由层组合实现，暂不改领域**：加绑的 `host_id` 从服务端 `host_code.create` 审计记录恢复关联；Passkey 挑战由路由落库；手机 probe-report 与 admin deleteHost 由路由组合 + 审计（actorKind=device/admin）。T8 后如需收敛进领域层再统一重构。
3. **恢复码**：本轮保持 T2 的 base64url（原样透传）；§12.6 的 26 符号分组格式推迟到 T8 后统一（客户端已兼容 trim）。
4. **ACME TXT 不可见**：响应 500 `internal` + `details{nameservers,missing}`；新增错误码 `dns_not_visible`（→502）备选，本轮不启用。
5. 语义补充：`invalid_invite`→400、`invalid_signature`→401、越界 body→413；`probe.reason` 词汇表加 `address_unknown`、`phone_unreachable`；主机 `online` = `lastSeenAt` 5 分钟内；主机码轮询限流 key = `codeId`。
6. `/v1/auth/{device,passkey/*}` 挑战桶限流 60/h/IP —— **要求 T8 前由小补丁加上**（防止挑战端点被刷）。
7. shared `API_ROUTES` 计数 34→35 与 pnpm-lock 变更：lead 接纳（随本提交入库）。
8. **e2e 必须走 HTTPS**（会话 cookie 带 Secure；本地 http 不回传）。T8 用自签证书或反代。

## 15. 寻址与证书模式变更（2026-12-11 用户决策，取代 AK/DNS 路径）

**决策**：主机地址**不经 DNS**，手机直接用 `https://[<ipv6>]:<port>/` 连接；主机证书由**本地私有 CA** 签发（IP SAN）。因此**不需要任何 DNS 服务商凭据（AK）**。

**依据（均已实测）**
1. DSH 主机端源码无 `webauthn`/`passkey`/`serviceWorker`/`crypto.subtle` 依赖 → 主机端不要求域名 origin；「RP ID 不能是 IP」不构成阻碍。
2. DSH `parsePublicUrl` 接受 `https://[<ipv6>]:<port>/`；`connection.trustedHosts` 对 IPv6 要求方括号。
3. `isBindAddressAuthority()` 会为 IPv6 绑定地址补方括号 → **监听绑定到该 IPv6 时，`Host: [<ipv6>]:<port>` 天然被放行，无需写 trustedHosts**。
4. Let's Encrypt 的 IP 证书仅 6 天有效期且**不支持 DNS-01**（仅 http-01/tls-alpn-01），且需公网 80/443 入站 → 不适合家宽主机。故用私有 CA。
5. node-forge 生成 CA + IPv6 IP SAN 叶子证书，Node TLS 以 IP 字面量校验通过（`authorized=true`）；不挂 CA 则 `UNABLE_TO_VERIFY_LEAF_SIGNATURE`。

**代价（用户已接受，须在文档与卡片中明示）**
- 每台手机需安装一次 `ca.pem`：iOS 还要到「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任；Android 装为「VPN 和应用」用途。
- IPv6 地址变化 → 叶子证书自动重签（本地、无网络），但 **DSH 登录 cookie 绑定 authority**（`dsh-remote-<sha256(authority)>`），地址变化后手机需重新配对（电脑上点一次「允许」）。这是 DSH 方案 II 的固有限制，不改。

### 15.1 `fqdn` 的新语义
`fqdn = <subdomain>.<DSH_BASE_DOMAIN>` **保留为稳定标识/显示名**（绑定、审计、去重仍用它），但**不再写入任何 DNS 记录**，也不要求可解析。手机连接一律用 `ipv6` + `port`。

### 15.2 schema 变更（`@dsh-link/shared`）
- `DeviceHostSummary` 新增 `ipv6: IPv6AddressSchema.nullable()`、`hasCa: z.boolean()`。
- `HostAddressUpdateResponse` 的 `dnsUpdatedAt` 改为 **nullable**（无 DNS 模式下为 `null`）。
- `CertificateUpdateRequest` 新增可选 `caPem: z.string().max(16384)`。
- `PluginConfig` 新增 `certMode: 'local-ca' | 'acme'`，默认 `'local-ca'`。

### 15.3 server 变更
- `DNS_PROVIDER` 新增取值 `none`：不产生任何网络写操作。`upsertAaaa`/`deleteAaaa`/`setTxt`/`clearTxt` 立即 resolve，`waitForTxt` 返回 `true`。`aliyun`/`dnspod`/`fake` 行为不变（保留给将来）。
- `PUT /v1/hosts/{id}/address`：`DNS_PROVIDER=none` 时跳过 AAAA 写，响应 `dnsUpdatedAt=null`。
- 迁移 `005_host_ca.sql`：`hosts` 增列 `ca_pem text`。
- `PUT /v1/hosts/{id}/certificate` 存 `caPem`（可选）。
- 新增 `GET /v1/hosts/{id}/ca.pem`：session 鉴权且调用方须绑定该主机；`200 text/plain; charset=utf-8`（PEM 正文），`404` 当未上报；供手机安装根证书（该端点经 `api.<域名>` 真证书提供，故安装前也可安全下载）。
- `buildDeviceHostSummary` 填 `ipv6`（复用 `wireIpv6`）与 `hasCa`。

### 15.4 插件变更
- `certMode=local-ca`（默认）：状态目录新增 `ca.pem`/`ca-key.pem`（密钥 0600，CA 有效期 10 年）；叶子证书 `cert.pem`/`key.pem`（90 天，IP SAN = 当前 IPv6，另含 `::1` 便于本机自检）。地址变化 → 重签叶子并重写监听行（无网络）。
- 签发实现用 `node-forge`（**每次签名必须新建 `forge.md.sha256.create()`**，复用摘要对象会得到 `CERT_SIGNATURE_FAILURE`）。
- `publicUrl` = `https://[<ipv6>]:<port>/`；监听 `host` = 该 IPv6。
- 上报证书时带 `caPem`。
- `certMode=acme` 保留原 DNS-01 路径（需要 `DNS_PROVIDER` 与凭据）。
- 降级原因新增 `ca_error`。

### 15.5 web 变更
- 主机链接与自检一律基于 `ipv6`+`port`：`https://[<ipv6>]:<port>/`（无 `ipv6` 时显示「主机尚未上报地址」）。
- 主机详情页在 `hasCa` 为真时提供「安装根证书」链接：`<api>/v1/hosts/<hostId>/ca.pem`，并给出 iOS/Android 安装步骤提示。

## 16. 启动令牌复用 + 设备公钥加密中转（消除「IP 变化重新配对」）

**依据（DSH 0.2.3-alpha.4 源码核实，`/tmp/dsh-023`）**
- 启动令牌（启动 URL 里的 `?token=`）是**进程级、与 authority 无关**：缓存在 `PROCESS_LAUNCH_TOKENS`（`dsh-host-authentication-token/src/browser-auth.ts:34,73-79,270`），兑换时只用**当前请求的 Host** 现算 cookie 受众（:326-328）。
- 令牌**不持久化**；**只重载 host/port/tls 不重启进程时保持不变**（README:42）；**进程重启即变**。
- 令牌**可复用、无速率限制**（README:41）；一次性语义只在 QR 票据（`login-tickets.ts:70-76`，用后 410）。
- 兑换入口：`GET /?token=<token>`（要求 `pathname === '/'`）→ `303 Location: ./` + `Set-Cookie`；源不可信 `403`，令牌错/缺 `401` 纯文本。
  - **API 客户端等价入口**：`GET /connect?token=<token>`（`CONNECT_PATH`，`dsh-host-authentication-token/src/index.ts:62` 以 `auth:'anonymous'` 注册）→ `302` + **同名** cookie `dsh-auth-<sha256(authority)>`，只是 payload 版本 2（带 `PeerId`），且需可选 `interactions=answer|none`（默认 `none`）。脚本化验证（e2e）用这条；手机浏览器用 `/?token=`（版本 1 payload）。
- 插件取带令牌 URL 的**唯一通用途径** = `webserver/entry-url` 事件（`dsh-web-app/src/index.ts:238` 发射，Token 注入 `dsh-host-authentication-token/src/index.ts:152-154`）；`getAdvertisedUrl()` / `DSH_WEB_URL` **不含**令牌。
- 主机侧**无** WebAuthn / 客户端证书（全仓零命中；`dsh-host-webserver/src/index.ts:681`）。
- fence 接受 loopback / bind IP 任意端口 / `trustedHosts`（`api-request-trust.ts:105-111,134-150`）→ 新 IPv6 作为 bind IP 自动放行。
- 旧 cookie 仍失效（cookie 名 = `sha256(authority)`，载荷 authority 必须等于请求 authority，`remote-auth.ts:105-107,194`）→ **必须换新 cookie**。

**结论**：进程未重启时，手机用**同一令牌**在 `https://[<新ipv6>]:<port>/?token=<同一令牌>` 换新 cookie 即可恢复会话，**无需 pairing / owner 批准**；仅进程重启后需要新令牌（由 §16.3 上报覆盖）。

### 16.0 机制核实结论（2026-12-11，源码级）
- **Web UI 接受启动令牌铸出的 cookie**：两个 provider 注册进同一条准入链（`dsh-client-connection/src/rpc-host.ts:87-97`），`/api` 路由 `auth:'required'` 遍历所有 provider（`authentication.ts:41-56`）；token provider 对 v1 cookie 返回 owner peer（`dsh-host-authentication-token/src/index.ts:36-41`）。
- **铸出的是 `dsh-auth-<sha256(authority)>`**（`browser-auth.ts:128-130,321-350`），与配对票据的 `dsh-remote-*` **不冲突**（名字不同；清理只匹配 `^dsh-auth-[A-Za-z0-9_-]{43}$`，`browser-auth.ts:21,170-180`）。
- **令牌来源有两个且等价**：`webserver/entry-url` 事件，或 owner 侧 `remoteConnection.loginUrl()`（`dsh-client-remote-connection/src/index.ts:195-205,232-238`，取同源同路径、恰好一个 `token` 参数的条目）。后者是 owner API（`@Remote` + `requireOwner()`），**绕过 owner 批准**。
- **生命周期**：令牌 = 内存 WeakMap、进程重启即轮换、不持久化、**无撤销接口**（只能重启进程）；cookie 签名密钥**持久化** → authority 不变时 cookie 跨重启有效。两种 cookie 均 30 天绝对到期、不续期（`token/index.ts:23`、`remote/index.ts:63`）。
- **不存在「免认证」配置**：webserver 只有 host/port/tls/compression；`auth` 只按路由写在代码里（`'anonymous'|'required'|'deny'`，`webserver/src/index.ts:95,780-790`）。唯一匿名面是 remote 注册的 `/`、`/connect`、`/pairing/*`（仍各自交换凭据）。
- **附带收益**：手机持有令牌后，30 天 cookie 到期也能自助重铸，无需 owner。
- **⚠️ 与 DSH 官方指引的偏离（必须记录）**：源码注释要求 *"reusable until the Host process restarts; **never persist or log it**"*（`dsh-client-remote-connection/src/index.ts:230-231`）。本方案**明文令牌**只在主机内存与手机 IndexedDB；服务器只存**端到端密文**（仅手机不可导出的设备私钥可解）。这是为「地址变化/进程重启后零 owner 批准」做的**有意偏离**，风险见 §16.6。

### 16.1 schema（`@dsh-link/shared`，新文件 `src/api/bootstrap.ts`）
**为什么不用既有设备密钥**：`packages/web/src/device-key.ts` 的设备密钥是 **ECDSA P-256**（usages `['sign']`）；WebCrypto **不允许**用 ECDSA 私钥做 ECDH（算法不匹配 → `InvalidAccessError`），且 usages 生成后不可修改。故**必须新增一对 RSA-OAEP 密钥**（手机持有，私钥 `extractable:false`）。

- `BootstrapPublicKeyRequest`: `{ publicKeySpkiB64url: z.string().min(64).max(2048) }`（RSA-OAEP-256 / 2048 的 SPKI，base64url）。
- `BootstrapKeysResponse`: `{ keys: z.array({ deviceId: z.string().uuid(), publicKeySpkiB64url: z.string().min(64).max(2048) }) }`。
- `BootstrapPutRequest`: `{ items: z.array({ deviceId: z.string().uuid(), ciphertextB64url: z.string().min(64).max(8192) }).max(64) }`。
- `BootstrapCiphertextResponse`: `{ ciphertextB64url: z.string().min(64).max(8192), updatedAt: z.string().datetime() }`。
- 容量：RSA-OAEP-256 + 2048 的明文上限 = 256 − 2×32 − 2 = **190 字节**；启动令牌是 32 字节随机 base64url（43 字符）→ 远小于上限。

### 16.2 server
- 迁移 `006_device_bootstrap.sql`：`devices` 增列 `bootstrap_public_key text`；新表 `device_bootstrap_ciphertexts(device_id uuid, host_id uuid, ciphertext text, updated_at timestamptz, PRIMARY KEY (device_id, host_id))`，外键随 `devices`/`hosts` 删除。
- `POST /v1/devices/me/bootstrap-key`（session 鉴权）：覆盖写本设备公钥 → `204`。
- `GET /v1/hosts/{id}/bootstrap-keys`（**插件鉴权**）：返回该主机**已绑定、未撤销、且已登记公钥**的设备 `{deviceId, publicKeySpkiB64url}`；无则 `keys: []`。
- `PUT /v1/hosts/{id}/bootstrap`（**插件鉴权**）：整批覆盖该主机的密文 → `204`。服务器**只存密文**，任何日志/响应不得出现令牌明文。
- `GET /v1/hosts/{id}/bootstrap`（session 鉴权 + 须绑定该主机）：返回**本设备**的密文；无则 `404`。

### 16.3 插件
- 令牌来源（二选一，等价）：`webserver/entry-url` 事件，或 owner 侧 `remoteConnection.loginUrl()`（`dsh-client-remote-connection/src/index.ts:195-205,232-238`，`@Remote` + `requireOwner()`）。取到的 URL 里 `token` 查询参数即令牌。
- 把令牌存入**内存**（不写状态目录、不写日志；日志须过 `scrubSecrets()`）。令牌是 32 字节随机 base64url（`SECRET_BYTES=32`），**不透明字符串**，无需解析。
- 设置卡片新增「备用启动链接」：QR 内容 = `<PUBLIC_URL>/app/#bootstrap=<hostId>.<token>`（走 fragment，不进服务器日志）+ 复制按钮。
- 令牌出现/变化后：`GET /v1/hosts/{id}/bootstrap-keys` → 逐设备加密 → `PUT /v1/hosts/{id}/bootstrap`。
  加密（**必须与 WebCrypto `RSA-OAEP` + `SHA-256` 逐字节兼容**）：
  ```ts
  // ⚠️ 不能把 DER 字节直接传给 publicEncrypt：Node 会把 Buffer 当 PEM 文本解析并报错。
  const key = createPublicKey({ key: Buffer.from(spkiB64url, 'base64url'), format: 'der', type: 'spki' })
  const ciphertext = publicEncrypt(
    { key, oaepHash: 'sha256', padding: constants.RSA_PKCS1_OAEP_PADDING },
    Buffer.from(token, 'utf8'),
  )
  // → base64url(ciphertext)
  ```
  无临时密钥、无 iv、无 tag；密文固定 256 字节。**必须有一个用 Node `crypto.webcrypto.subtle` 按 §16.4 步骤解密的单测**证明双端兼容。
- 无绑定设备时**静默跳过**（不算降级，不置 `ca_error`）。

### 16.4 web
- **新增一对 RSA-OAEP 密钥**（与既有 ECDSA 设备密钥并存，互不影响）：
  `crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: 'SHA-256' }, /* extractable */ false, ['encrypt', 'decrypt'])`。
  私钥 `extractable:false` 存 IndexedDB（**与设备密钥同库同 store 之外的独立 store**，不要覆盖既有记录）；
  公钥 `exportKey('spki', publicKey)` → base64url → `POST /v1/devices/me/bootstrap-key`。
  **必须复用 `packages/web/src/key-store.ts` 的 IndexedDB 打开逻辑与错误处理**，不要另起一套。
- 扫桌面 QR（或手动粘贴）解析 `#bootstrap=<hostId>.<token>` → 存 IndexedDB（按 hostId）。
- 连接主机：常规打开 `https://[<ipv6>]:<port>/`；当地址变化 / `401` / cookie 失效且本地有令牌时，改开 `https://[<ipv6>]:<port>/?token=<token>`。
- 进程重启场景：`GET /v1/hosts/{id}/bootstrap` → `crypto.subtle.decrypt({ name: 'RSA-OAEP' }, 私钥, base64url→ArrayBuffer)` → `TextDecoder` → 令牌 → 存本地 → 换 cookie。
- **恢复触发（实现评审后定稿）**：主机 cookie 在对端 origin，手机页**无法跨域探测 401**，唯一可靠信号是「服务端有无密文」。故策略为：地址变化 → 用本地令牌换 cookie；本地无令牌且有设备私钥 → **无论地址是否变化都尝试取密文恢复**，恢复成功以 `unauthorized` 语义使用。IndexedDB 全库统一一个打开函数（v2，幂等建 `keys`/`bootstrap-keys`/`bootstrap-tokens`，v1→v2 不动既有设备密钥）。
- **插件容错**：逐设备加密，单个坏公钥跳过并计数，其余照常上报；全部失败才置 `failed`（不影响证书/地址流程）。
- iOS Safari / Android Chrome 的 WebCrypto RSA-OAEP 2048 均支持；**必须有一个单测用 `crypto.subtle` 解密 Node `publicEncrypt` 的产物**证明双端兼容。

### 16.5 验收（可机测）
1. 插件：`entry-url` 后令牌只在内存；状态目录无令牌文件、日志无令牌；卡片渲染出含 `?token=` 的链接。
2. e2e 地址变化：手机用**旧令牌** + 新 IPv6 访问 `/?token=` → `303` + 新 cookie；pairing 路由**零调用**（无 owner 批准）。
3. e2e 进程重启：插件上报密文；断言响应体与 DB 均**无令牌明文**；手机用既有设备私钥解密 → 换 cookie 成功。
4. 负例：非绑定设备 → `403`/`404`；密文或临时公钥被篡改 → 解密失败且不落本地。
5. **入口一致性**：见 §16.0——已核实 `?token=` 铸出的 `dsh-auth-*` 被 Web UI 接受（源码级）。实现时仍须在 rig 里跑一次真机式验证（`GET https://[ipv6]:port/?token=` → `303` + `dsh-auth-*` cookie → `GET /api/...` 200）。

### 16.6 代价与风险
- 令牌是**全权限 bearer**：可复用、无速率限制、不绑设备、**不可撤销**（只能重启 DSH 进程，会踢掉所有会话）；泄露即在进程存活期内永久有效。
- **有意偏离 DSH 官方指引**（"never persist or log it"）：明文令牌存手机 IndexedDB（与设备私钥同级保护）+ 主机内存；服务器只存端到端密文。
- 服务器只存密文 + 临时公钥：**不接触令牌明文**、不接触 CA 私钥、不接触会话流量。
- 设备私钥 `extractable: false` 存 IndexedDB：清除站点数据 / 换手机即丢失 → 退回 owner 批准一次（可接受降级）。
- 临时公钥与密文由插件一次性生成，服务器不做转发/解密；无前向保密（主机与手机各自的私钥长期存在）。
- **修正 §15 代价说明**：地址变化**不需要**重新配对（见 §16 结论）；仅进程重启后需要新令牌，且由 §16.3 自动覆盖。
