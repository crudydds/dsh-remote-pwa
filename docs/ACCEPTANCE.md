# T8 e2e 验收结论

`docs/TASKS.md` T8：在 rig（DSH 0.2.3-alpha.4 + 临时 `DSH_HOME` + `DNS_PROVIDER=fake` + 本地 CA）里把
「主机码绑定 → 地址上报 → DNS → 证书 → 改三行 → 手机端页面流程」跑通。

- **结论：通过。** `scripts/e2e/run-e2e.sh` 退出码 **0**，**116/116 断言 PASS，0 FAIL**（逐条 PASS/FAIL 行见运行日志）。
- 复跑：`./scripts/e2e/run-e2e.sh`（`E2E_KEEP=1` 保留工作目录，`E2E_TMP=<dir>` 指定目录，`DSH_RIG` 复用 rig）。
- 工作目录在系统临时目录（`dsh-e2e-<ts>`），跑完自动删除；从不触碰真实 `~/.dsh`。
- 拓扑：`e2e.mjs` →（HTTPS）自签 TLS 终结者 → 注册服务器（PGlite）；同时启动 DSH（rig Node、临时
  `DSH_HOME`、`dsh-link` 插件）并通过真实 HTTP/HTTPS 与插件交互。Cookie 是 `Secure`，所以注册服务器
  必须走 HTTPS（§14.8），TLS 终结者就是部署里的反向代理形态。

## 1. 场景覆盖（116 条断言）

| # | 场景 | 断言 | 结论 |
|---|---|---|---|
| 0 | 产物齐全 / rig / 自签 CA / healthz over HTTPS | 001–006 | PASS |
| 1 | admin 邀请码（26 符号）、错 token 401 | 007–009 | PASS |
| 2 | 设备注册 + 签名 + **WebAuthn 成功路径**（软件 authenticator） | 010–029 | PASS |
| 3 | 主机码绑定（插件 cookie → lookup → approve → 插件拿 token） | 030–044 | PASS |
| 4 | 三行配置（其他键保留、pid 不变、监听 401、自愈） | 045–060 | PASS |
| 5 | 地址上报 → fake DNS AAAA（幂等 / 变更重写） | 061–073 | PASS |
| 6 | ACME TXT set / visible / clear / 重写 | 074–077 | PASS |
| 7 | probe reachable（`NODE_EXTRA_CA_CERTS` 注入 CA） | 078–082 | PASS |
| 8 | 手机端页面 + `devices/me` + `hosts`（bindingId） | 083–094 | PASS |
| 9 | 隔离（令牌 A 操作主机 B 404）/ 限流（第 61 次 429）/ 服务器宕机不影响插件与监听 | 095–112 | PASS |
| 10 | 清理：无残留进程 / 监听 | 113–116 | PASS |

## 2. T8 验收清单逐条

1. **新用户从绑定到手机可访问全程不改配置 —— 通过。** 注册 → 绑定 → 插件拿到设备令牌 → 手机列表可见宿主
   （#010–#044）；配置三行由**插件**写入（#047「the three rows were written by the plugin, not the e2e」）。
2. **地址变化后 DNS 更新 —— 通过。** 地址上报幂等 `changed:false`（#070）、变更 `changed:true` 并回传 fqdn
   （#071），服务器 `hosts.ipv6/port` 落库（#068）、`lastSeenAt` 刷新；DNS 写入走 `DNS_PROVIDER=fake`。
3. **三行配置保留其他键 —— 通过。** 恰好 `webserver / web-runtime / connection` 三行（#047），
   `compression` 三键保留（#049），`publicUrl` 跟随监听（#052/#063），`trustedHosts` 增加 fqdn（#053），
   `tls.certFile/keyFile` 为状态目录绝对路径，改后 `pid` 不变、进程未重启（#055）。
4. **未登录只能看到登录页且 `/api` 拒绝 —— 通过。** `/api/dshLink/status` 匿名 401（#026，用**无 cookie**
   的新客户端），`/` 匿名 401 且返回 HTML 登录门禁而非宿主数据（#027/#028）；写操作缺 `X-DshLink-Client`
   或跨源 403（#024/#025）。DSH 0.2.3 的 `/` 基线是 401（`scripts/rig/run-t7.sh:151`），登录页为 `/connect`。
5. **一个令牌改不了其他主机 —— 通过。** 令牌 A → 主机 B 404（#102），令牌 B → 主机 A 404（#103，契约 §2.3）。
6. **服务器不可用时已生效监听不受影响 —— 通过。** 杀掉注册服务器（#108）后：Remote `status` 仍 200 且
   `state=ready`（#110），`https://[<地址>]:<port>/` 仍 401（#111）。
7. **WebAuthn 成功路径（软件 authenticator）—— 通过。** 设备签名 raw `r||s` 被接受（#013）、rpId 跟随
   `PUBLIC_URL`（#015）、attestation 验证 200（#016）、Secure+HttpOnly+SameSite=Lax cookie（#017）、
   断言登录 200（#023）、首次注册计入 step-up 并下发 10 个恢复码（#020/#021）。
8. **限流第 61 次 429 —— 通过。** 60 次放行、第 61 次 429 且 `error.code=rate_limited` + `Retry-After`
   （#104/#105/#106）。
9. **probe 可达性 —— 通过。** 真实 TLS 监听返回 `reachable`/`source=prober`（#078/#080），结果落库（#081）。
10. **清理 —— 通过。** 无残留进程（#113）与监听（#114–#116）。

## 3. 未能自动化（明确未验证）

| 项 | 原因 | 验证方法 |
|---|---|---|
| 卡片 UI（渲染、二维码、轮询动画） | rig 无浏览器，仅有纯函数/浅渲染单测（`docs/spikes/t7-wiring.md:63`） | 按下方 T7 清单人工验收 |
| 真实浏览器 WebAuthn（iOS 18+/Android） | 无真机；e2e 用 `scripts/e2e/authenticator.mjs` 软件 authenticator | 按下方 T5 清单人工验收 |
| 真实 aliyun / DNSPod API | e2e 固定 `DNS_PROVIDER=fake`（真实 provider 需账号与配额） | T9 部署后用真实域名跑 `hosts/address` 一次，比对控制台记录 |
| 真实 Let's Encrypt 签发 | e2e 不跑 ACME 全流程，只验证 TXT 契约端点（#074–#077）与证书窗口（#060）；证书为本地 CA 签发 | 真实域名 + PSL 委托后人工签发一次，检查 `cert.pem` 与自动续期 |

## 4. 真机人工验收清单（合并 T5 12 条 + T7 8 条）

**T5 手机端（12）**
1. iOS Safari 18 / Android Chrome 打开 `https://<fqdn>/app/`，中文界面正常、无横向滚动。
2. 邀请码兑换页：生成设备密钥（WebCrypto P-256，**不可导出**）并完成 Passkey 注册。
3. 首页显示设备名与「已绑定」；强制刷新、关标签页重开后状态仍在（IndexedDB）。
4. 重新用 Passkey 登录成功（不要求重新输入邀请码）。
5. 恢复码页显示 10 个一次性码，可复制/保存，仅显示一次。
6. 用恢复码在新设备恢复：旧密钥轮换、旧会话失效、绑定保留。
7. 扫码进入 `/app/bind?code=…`，显示主机码确认页，点「确认绑定」成功。
8. 主机列表显示在线状态、当前地址、证书到期时间。
9. 主机详情「手机端自检」`fetch(fqdn,{mode:'no-cors'})` 成功，失败时给出可读中文原因。
10. 解绑后列表移除，旧主机码不可再用。
11. 未登录直接访问 `/app/hosts` 跳转登录，不闪现任何宿主数据。
12. 全部错误提示为中文（401/403/429/500 各有可读文案），429 显示等待秒数。

**T7 设置卡片（8）**
1. DSH 设置页出现「远程访问」卡片（`settings.remoteConnection.extensions` 优先，回退 `settings.general.item`）。
2. 初始态显示「未绑定」+「绑定」按钮，中文文案。
3. 点「绑定」→ 显示 8 位主机码 + 二维码（可被手机相机识别）。
4. 手机确认后卡片轮询到令牌，显示子域名、当前地址、证书到期。
5. 显示探测结果（reachable + 延迟）。
6. 服务器不可达时显示可读中文错误，并有重试入口。
7. 「撤销所有设备」生效：状态回到 unbound，`<DSH_HOME>/dsh-link/host-token` 被删除。
8. 改三行后卡片仍显示 ready，且 DSH 进程未重启（pid 不变）。

## 5. 发现并修复的 bug

| # | 位置 | 现象 → 修复 |
|---|---|---|
| 1 | `packages/server/src/domain/identity.ts:124-138` | 设备签名只按 DER 验，手机 WebCrypto 的 raw `r‖s` 全被判 `invalid_signature`（T2 单测用 Node 默认 DER，故未暴露）。改为 DER 失败且长度 64 时再按 IEEE-P1363 验。**前任首次修复的写法无效**：`verifier.verify(key, sig, 'ieee-p1363')` 的第三参是*文本编码*不是 `dsaEncoding`，运行时静默按 DER 解析 → 恒 false；已改为 one-shot `crypto.verify('SHA256', data, { key, dsaEncoding }, sig)`（`identity.ts:131-137`）。回归单测：`packages/server/test/identity.test.ts`「accepts the raw 64-byte r‖s signature…」。 |
| 2 | `packages/shared/src/api/webauthn.ts:116` | `userHandle` 只允许 string/省略，浏览器 `toJSON()` 发 `null` → 断言登录 400。改为 `nullish()`。 |
| 3 | e2e 脚手架（`scripts/e2e/e2e.mjs`） | ① `Phone.api` 的 `admin:true` 覆盖显式 `Authorization`，导致「错 token 应 401」用真 token 通过；② 同理 `origin` 覆盖，跨源 403 测不出来；③ 「匿名」检查复用了已登录客户端；④ `DshClient` 不带 CA，phase B 的 HTTPS 登录直接超时；⑤ 地址监视器会关掉 `::1` 监听，轮询旧客户端只会 `ECONNREFUSED`，改为读插件写入的行；⑥ `dshPid` 未使用触发 lint。 |
| 4 | `scripts/e2e/authenticator.mjs` | 文件是 `.mjs` 却含 TS 语法（`type KeyObject`、接口、泛型），Node 直接 `SyntaxError`；已改写为合法 JS（JSDoc 保留类型意图）。 |

## 6. 门禁

- `pnpm -w test` → **退出码 0**（18 文件 / 294 测试全绿，含新增 raw 签名回归测试）
- `pnpm -w typecheck` → **退出码 0**
- `pnpm -w lint` → **退出码 0**
- `scripts/e2e/run-e2e.sh` → **退出码 0**，116/116 PASS

## 7. 已知限制

- e2e 依赖宿主有全局 IPv6（阶段 4 需要把监听迁到全局地址）；无全局 IPv6 的机器上阶段 4 起会失败，
  这是环境限制而非产品缺陷（主机绑定阶段会按契约降级为 `no_ipv6`，见 #036）。
- 证书由本地 CA 签发并注入 `NODE_EXTRA_CA_CERTS`（等价于生产里私有 CA 的信任方式），不代表 Let's Encrypt 已跑通。
