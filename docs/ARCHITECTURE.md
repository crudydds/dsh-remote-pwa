# dsh-remote-pwa 架构（模块边界与信任边界）

> 目标：手机用**官方 DSH Web UI（装成 PWA）**经公网 IPv6 直连用户电脑上的 DSH；服务器只负责「找到地址」和「签发证书」，不经手会话流量。
> 原始调研见 `docs/DeepSeek Harness 远程控制 PWA 方案调研.docx`。本文件是实现依据，冲突时以本文件为准。

## 1. 已定决策

| 决策 | 选择 | 理由 |
|---|---|---|
| 目标 DSH 版本 | **0.2.3-alpha.4（锁定）** | 本机 0.2.2-rc.5 没有「远程连接」与 `connection.authentication`；0.2.3-alpha.4 是 npm 上含这些能力的最新 alpha |
| 手机登录 DSH | **方案 II：官方远程连接直通** | dsh-link 不签发 cookie；手机扫 DSH 官方二维码登录。绑定记录只表达归属，**不构成访问控制**（见 §6 已知限制） |
| 服务身份 | **邀请码 + 设备密钥 + Passkey** | 邀请码（知道）一次性、绑定设备；设备密钥（持有）WebCrypto ECDSA P-256 不可导出；Passkey（生物/PIN）作第二因子。不设账号表，**设备即主体** |
| 绑定关系 | 一个手机设备可绑定多台主机；每条绑定可单独撤销 | 设备 ↔ 主机 多对多（`bindings` 表） |
| 主机接入 | **主机码 + 手机批准**（设备授权模式） | 插件申请主机码并显示二维码 → 手机扫码确认 → 插件轮询取设备令牌 |
| 网络 | 手机 ⇄ 用户电脑 **IPv6 直连**；服务器只需 **公网 IPv4 入口** | 服务器无公网 IPv6 不影响；探测不依赖服务器（§4） |
| DNS | 适配层 + **阿里云（优先）/ DNSPod** 真实实现 + 内存假实现 | 服务器在中国大陆；Cloudflare 作为后续可选适配器 |
| 证书 | 用户电脑跑 ACME（DNS-01），服务器只代写 TXT | 私钥不出机；用户电脑不必开 80 |
| 变更生效 | 插件用 `ctx.configEditor.edit()` 改三行配置，只重载这三行 | 不重启 DSH 进程（以 `docs/spikes/config-editor.md` 实测为准） |
| 推送 | 不做 | 回到 PWA 手动刷新 |

## 2. 仓库结构与模块边界

```
dsh-remote-pwa/
├── packages/
│   ├── shared/      @dsh-link/shared   纯类型 + zod schema + 纯函数 + 端口接口（零 I/O、零依赖运行时）
│   ├── server/      @dsh-link/server   登记服务：身份、主机、DNS 适配、探测转发、审计
│   ├── web/         @dsh-link/web      手机端页面（静态资源）：邀请码注册、登录、绑定确认、主机列表与自检
│   └── dsh-link/    dsh-link           DSH 插件：Host 半边（地址/证书/配置/状态）+ Client 半边（设置卡片）
├── scripts/rig/     DSH 0.2.3 实验与 e2e 脚手架（临时 DSH_HOME，不碰真实环境）
└── docs/            架构、契约、任务单、状态、实验报告
```

**依赖方向（只允许向下）**：`server → shared`、`web → shared`、`dsh-link → shared`。禁止 `shared` 依赖任何其他包；禁止 `server` 与 `dsh-link` 互相引用；`server` 与 `web` 之间只有「静态文件托管」与「HTTP API」两种关系。

**各包内部边界**

| 包 | 允许做 | 禁止做 |
|---|---|---|
| `shared` | 类型、schema、IPv6 分类、端口接口 | 文件/网络/数据库/进程 I/O |
| `server/domain` | 纯业务规则（可用内存仓库测试） | 直接 `pg`、直接调 DNS HTTP |
| `server/db` | SQL、迁移、仓库实现（`Queryable` 接口） | 业务判断 |
| `server/dns` | 只实现 `DnsProvider` 端口 | 读写数据库 |
| `server/routes` | 解析/校验/鉴权/限流 → 调 domain | 内联 SQL、内联 DNS 调用 |
| `web` | 浏览器端逻辑（设备密钥、Passkey、页面） | 服务端逻辑、接触主机令牌 |
| `dsh-link/src/dsh` | **唯一**接触 DSH API 的适配层（configEditor、credentials、home-paths、timer、logger） | 业务编排 |
| `dsh-link/src/core` | 状态机、地址监视、ACME 编排、注册客户端（只依赖端口） | 直接 import DSH API |

## 3. 端到端流程

**A. 手机设备注册（邀请码绑定设备）**
1. 手机打开 `https://api.<域名>/` → 输入邀请码 → 页面生成不可导出的 ECDSA P-256 密钥对（IndexedDB）
2. `POST /v1/invites/redeem` 提交邀请码 + 公钥 → 邀请码作废并绑定该设备 → 返回挑战
3. 页面用私钥签名 → `POST /v1/auth/device` → 登录页创建 Passkey（`navigator.credentials.create`，userVerification=required）→ `POST /v1/devices/me/passkeys`
4. 之后每次登录 = 设备签名 + Passkey 断言；页面提示保存恢复码

**B. 主机绑定（手机扫码）**
1. 插件卡片点「绑定手机」→ `POST /v1/host-codes` → 得到 `codeId` + `hostSecret` + 短码 + 确认 URL → 卡片显示二维码
2. 手机扫码 → 打开 `https://api.<域名>/bind?code=<短码>` → 已登录则显示「绑定主机」确认 → `POST /v1/host-codes/{codeId}/approve`
3. 插件轮询 `POST /v1/host-codes/{codeId}/token`（带 `hostSecret`）→ 批准后一次性拿到 `hostId`、子域名、**设备令牌**（服务器只存哈希）

**C. 地址上报 → DNS → 证书 → 监听**
1. 插件选稳定的公网 IPv6（全局单播，排除临时/弃用地址；新地址连续两次相同才处理）
2. `PUT /v1/hosts/{id}/address` → 服务器校验、限流、写 AAAA（TTL 60）、审计
3. 插件跑 ACME DNS-01：`PUT /v1/hosts/{id}/acme-challenge`（服务器写 TXT 并等权威 NS 生效）→ 验证 → `DELETE`
4. 插件 `configEditor.edit()` 改 `webserver`（host/port/tls）、`web-runtime`（publicUrl）、`connection`（trustedHosts），保留各行其他键
5. 卡片显示状态；通了之后用户在「设置 → 远程连接」生成官方二维码，手机扫码登录，添加到主屏

**D. 运行中变更**

| 触发 | 动作 |
|---|---|
| 公网 IPv6 变化 | 去抖后先更新 DNS，再改 `webserver.host` |
| 证书距到期 < 30 天 | 重走 ACME（优先 ARI），写新证书后重载 `webserver` 行 |
| 心跳失败 | 指数退避；服务器不可用不影响已连上的手机 |
| 没有可用公网 IPv6 | 保持原配置，卡片显示「无公网 IPv6」 |
| 绑定列表变化 | 每 60 秒同步，卡片显示已绑定设备；方案 II 下不强制执行 |

## 4. 可达性探测

服务器**有 IPv6 出网**（已确认），探测直接在服务器上做：

1. **服务器直连探测（主，`Prober` 默认实现 `direct`）**：从服务器对 `<ipv6>:<port>` 发起 TLS 握手（`tls.connect`，`servername` = 主机 fqdn），校验证书链与名称，返回 `reachable` / `unreachable` + 耗时 + 失败原因。
2. **手机端自检（补充）**：主机详情页 `fetch('https://<fqdn>:<port>/', { mode: 'no-cors', cache: 'no-store' })`，成功即表示「当前手机所在网络能连上你的电脑」——移动网络与 Wi-Fi 的 IPv6 可用性可能不同，这一项最贴近真实使用。
3. **独立探测节点（可选）**：无状态服务，部署在任意有 IPv6 出网的机器；配置 `PROBER_URL` 时替代 `direct`。两者都不可用时返回 `status: 'unavailable'`，不视为失败。

## 5. 信任边界

| 数据 | 是否经过服务器 | 说明 |
|---|---|---|
| 会话内容、命令、代码 | 否 | 手机 ⇄ 用户电脑直接 TLS |
| DSH 登录凭据（cookie、二维码） | 否 | 方案 II 下由 DSH 官方远程连接端到端处理 |
| 证书私钥 | 否 | 只在用户电脑上生成与保存 |
| 设备令牌 | 仅哈希 | 256 位随机，服务器只存 SHA-256 |
| 公网 IPv6、子域名、ACME 验证值 | 是 | 公开 DNS 可见；TXT 验证后删除 |
| 设备公钥、Passkey 公钥 | 是 | 不含私钥；设备私钥不可导出 |

**服务器的能力与约束**：控制 DNS，技术上能冒充用户主机（信任边界在 DNS）。因此：绝不接触 DSH 登录凭据与设备私钥；所有 DNS 变更、绑定、令牌签发写审计日志。

## 6. 已知限制（方案 II 的代价）

- **绑定不等于准入**：DSH 官方远程连接没有按设备的权限或撤销列表，任何拿到官方二维码的人都能登录，且 cookie 有效 30 天。
- **单设备解绑不生效**：解绑只删除服务里的记录。要踢掉已登录设备，只能「撤销全部设备登录」（删除 `client-remote-connection/browser-session` 凭据记录并重载该行），所有手机需重新扫码。
- **二维码抢先兑换**：官方二维码 120 秒内任何持有者都可兑换。
- **升级路径**：若日后改为方案 I（dsh-link 注册 `connection.authentication` 提供者、自签 cookie），`bindings` 表与主机侧同步逻辑可直接复用，本轮不实现。
- 主机休眠/离线时无法连接；不做唤醒。
