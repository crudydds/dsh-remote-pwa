# 任务单与验收标准

> 每个任务 = 一个子代理。**只允许修改「路径」列出的文件**；不得 `git commit`/`checkout`/`stash`/`reset`（由 lead 统一提交）；不得触碰真实 `$DSH_HOME`（`~/.dsh`）、DSH profile、已运行的 DSH；测试一律用临时目录。
> 契约见 `docs/CONTRACTS.md`，边界见 `docs/ARCHITECTURE.md`。发现契约需要改动 → 停下，报告 lead。

## 依赖图

```
T0 底座+shared ──┬─> T2 server 领域/数据 ──┬─> T4 server 路由 ──┐
                 ├─> T3 server DNS 适配 ───┘                    ├─> T8 e2e 验收 ─> T9 部署
                 ├─> T5 web 手机端 ─────────────────────────────┤
                 └─> T6 dsh-link core ──> T7 DSH 适配+卡片 ─────┘
T1 spike configEditor ─────────────────────> T7
```

## T0 仓库底座 + `@dsh-link/shared`（无依赖）

**路径**：`package.json`、`pnpm-workspace.yaml`、`tsconfig*.json`、`vitest.config.*`、`.gitignore`、`.npmrc`、`README.md`、`packages/shared/**`，以及 `packages/{server,web,dsh-link}/{package.json,tsconfig.json,src/index.ts,test/.keep}`（仅骨架）
**内容**
- pnpm workspace（Node ≥ 24.21），TypeScript **5.x**（不要 7.x），vitest；`pnpm -w typecheck`、`pnpm -w test`、`pnpm -w lint`（eslint 最小配置）可用。
- 为 `server`、`web`、`dsh-link` 三个包建**最小骨架**（package.json + tsconfig + 空 `src/index.ts`），依赖只含 typescript/vitest；业务依赖由各自任务添加，避免后续任务互相改根配置。
- `shared`：契约 §1–§4 的全部类型与 zod schema（每个端点一组具名 schema）、错误码、IPv6 分类/归一化/稳定地址选择（纯函数）、邀请码/主机码/子域名生成与归一化（纯函数，随机源注入）、端口接口。
**验收**
1. `pnpm -w typecheck && pnpm -w test && pnpm -w lint` 全部退出码 0。
2. `packages/shared/package.json` 的 `dependencies` 只有 `zod`；`grep -rE "node:(fs|net|http|child_process)|fetch\(" packages/shared/src` 无命中。
3. 契约 §2 的每个端点都有请求/响应 schema，且各有一个解析样例的测试；IPv6 选择有表驱动测试（临时/弃用/ULA/链路本地/回环/文档前缀/多播/未指定/合法全局单播）。

## T1 spike：`configEditor` 改三行（已派发）

**路径**：`scripts/rig/**`、`docs/spikes/config-editor.md`
**验收**：`scripts/rig/run-spike.sh` 退出码 0；报告给出「可行/有条件可行」结论与可复用代码；无残留进程。

## T2 server 领域与数据（依赖 T0）

**路径**：`packages/server/src/domain/**`、`packages/server/src/db/**`、`packages/server/test/**`（仅领域与数据层，不写 HTTP 路由）
**内容**
- SQL 迁移（契约 §3 全表）+ 仓库实现，面向 `Queryable` 接口（`pg` 用于生产，`@electric-sql/pglite` 用于测试）。
- 领域规则：邀请码兑换、挑战签发/单次消费、设备签名校验、Passkey 注册/验证（`@simplewebauthn/server`）、恢复码、会话与 step-up、主机码申请/查询/批准/拒绝/轮询、令牌签发与哈希、子域名分配、地址校验与限流、绑定增删、审计写入。
- 所有规则对「仓库接口」编程，HTTP 层不得绕过。
**验收**
1. `pnpm --filter @dsh-link/server test` 退出码 0（用 PGlite，临时目录）。
2. 必测断言：令牌只存哈希；挑战单次使用；邀请码单次使用；主机码 5 分钟过期且只能批准一次；设备令牌跨主机操作被拒；地址非全局单播被拒；限流生效；每个审计动作都有写入。
3. `grep -rE "from 'fastify'|listen\(" packages/server/src/domain packages/server/src/db` 无命中（领域层不依赖 HTTP）。

## T3 server DNS 适配层（依赖 T0）

**路径**：`packages/server/src/dns/**`、`packages/server/test/dns/**`
**内容**：`DnsProvider` 的三个实现：`aliyun`（阿里云解析 OpenAPI，签名 v1/HMAC-SHA1）、`dnspod`（DNSPod API v3，TC3-HMAC-SHA256）、`fake`（内存，用于测试与本地）。含 `waitForTxt`（直查权威 NS，全部值可见才返回）。HTTP 调用经注入的 `fetch`，便于测试。
**验收**
1. `pnpm --filter @dsh-link/server test -- dns` 退出码 0。
2. 阿里云与 DNSPod 的签名串有**固定输入的期望值测试**；`upsertAaaa` 幂等（同值不产生多余变更）、`deleteAaaa` 对不存在记录不报错、`waitForTxt` 超时返回 false，均有测试。
3. 无真实网络调用（测试中 `fetch` 全部为注入的假实现）。

## T4 server 路由层（依赖 T2、T3）

**路径**：`packages/server/src/routes/**`、`packages/server/src/probe/**`、`packages/server/src/app.ts`、`packages/server/src/main.ts`、`packages/server/test/routes/**`、`packages/server/test/probe/**`、`packages/server/package.json`
**内容**：Fastify 应用：契约 §2 全部端点、统一错误体、`session`/`bearer`/`stepup` 鉴权、CSRF 头与 Origin 校验、按 IP 与按主机的限流、审计、`/app/` 静态托管与安全响应头（CSP 无 `unsafe-inline`）、`GET /v1/healthz`、优雅关闭。生产用 `pg` Pool；配置全部来自环境变量，启动时校验。
- **可达性探测**（架构 §4）：`Prober` 的 `direct` 实现——服务器直接对 `[ipv6]:port` 做 TLS 握手（`node:tls`，`servername` = fqdn，校验证书链与名称，超时 5 秒），返回 `reachable` / `unreachable` + 耗时 + 原因（`refused` / `timeout` / `tls` / `dns`）；设置 `PROBER_URL` 时改用远程探测节点；两者都不可用返回 `unavailable`。
**验收**
1. `pnpm --filter @dsh-link/server test` 退出码 0（`app.inject` 覆盖契约 §2 每个端点的成功与主要失败路径）。
2. 必测断言：未登录访问受保护端点 401；`session` 写请求缺 `X-DshLink-Client` 或跨源 403；`stepup` 端点对未做 Passkey 的会话 403；令牌 A 操作主机 B 返回 404；限流返回 429 + `Retry-After`。
3. `pnpm --filter @dsh-link/server build && node packages/server/dist/main.js` 在 `DATABASE_URL` 指向 PGlite 临时库、`DNS_PROVIDER=fake` 时能启动并通过 `curl /v1/healthz`。
4. 探测器测试：对本地 `[::1]` 上的 TLS 服务（测试自签 CA，通过选项注入）返回 `reachable`；端口关闭返回 `unreachable/refused`；证书名称不匹配返回 `unreachable/tls`；不可达地址在超时内返回 `unreachable/timeout`；未配置且不可用时返回 `unavailable`。

## T5 web 手机端（依赖 T0）

**路径**：`packages/web/**`
**内容**：静态站点（无框架或极轻量，构建到 `dist/`），页面：邀请码兑换 + 设备密钥生成（WebCrypto ECDSA P-256，IndexedDB，**不可导出**）、Passkey 注册/登录、恢复码展示与恢复、主机码确认（扫码入口 `/app/bind?code=…`）、主机列表与详情（在线状态、证书到期、**手机端可达性自检** `fetch(fqdn, {mode:'no-cors'})`、解绑）。API 客户端只依赖 `shared` 的 schema；中文界面；iOS 18+ / 近两年 Android。
**验收**
1. `pnpm --filter @dsh-link/web build && pnpm --filter @dsh-link/web test` 退出码 0。
2. `dist/` 中无内联脚本/样式（`grep -E "<script(?![^>]*src=)" dist/**/*.html` 无命中），可直接被 T4 的 CSP 托管。
3. 设备密钥与签名逻辑有单元测试（用 `node:crypto` 的 WebCrypto 实现）；私钥**从不**出现在任何网络请求体中（有断言）。

## T6 dsh-link core（依赖 T0）

**路径**：`packages/dsh-link/src/core/**`、`packages/dsh-link/src/ports/**`、`packages/dsh-link/test/core/**`
**内容**：纯逻辑，不 import 任何 DSH 包：状态机（契约 §5）、地址监视（去抖、稳定地址选择）、登记服务客户端（主机码轮询、地址上报、ACME TXT 代写、证书信息、绑定同步、指数退避）、ACME 编排（`acme-client`，经 `DnsChallengeWriter` 端口）、证书续期调度（优先 ARI）、配置变更计划（给出「要写入三行的完整 config」，含保留其他键的合并函数）、状态目录读写（0700/0600）。全部依赖端口，测试用假实现。
**验收**
1. `pnpm --filter dsh-link test -- core` 退出码 0。
2. 必测断言：地址变化需连续两次相同才触发；先 DNS 后改监听；证书 < 30 天才续期；心跳失败指数退避且不超过 5 分钟；无可用 IPv6 时不改动已生效配置；三行配置合并函数保留原有其他键。
3. `grep -rE "@deepseek-ai/" packages/dsh-link/src/core packages/dsh-link/src/ports` 无命中。

## T7 dsh-link DSH 适配层 + 设置卡片（依赖 T1、T6）

**路径**：`packages/dsh-link/src/dsh/**`、`packages/dsh-link/src/client/**`、`packages/dsh-link/index.ts`、`packages/dsh-link/client.ts`、`packages/dsh-link/cordis.patch.yml`、`packages/dsh-link/locale/**`、`packages/dsh-link/package.json`、`packages/dsh-link/docs/**`、`packages/dsh-link/icon.svg`
**内容**
- `DshAdapter` 实现：`configEditor` 读写三行（按 T1 实测做法）、`credentials`/`home-paths`/`atomic-write`、`ctx.timeout/ctx.interval`、`ctx.logger`。
- Host 半边：Remote 方法 `status()` / `bind()` / `unbind()` / `revokeAllDevices()` / `probe()`。
- Client 半边：设置卡片（`settings.remoteConnection.extensions` 优先；否则 `settings.general.item`），显示绑定状态、主机码二维码、子域名、当前地址、证书到期、探测结果、错误；中文文案。
- `package.json` 锁定 `engines.dsh`/`peerDependencies` 到 0.2.3-alpha.4。
**验收**
1. `pnpm --filter dsh-link typecheck && pnpm --filter dsh-link test` 退出码 0。
2. 在 T1 的 rig（DSH 0.2.3-alpha.4、临时 `DSH_HOME`）中：插件加载成功，Host 日志无该 entry 失败；`ctx.clientModules.graph()` 含 `dsh-link`；`curl` 调用 `status()` 返回当前状态；触发 `applyListenerConfig` 后 `curl -k https://[::1]:<port>/` 成功且进程未重启。
3. 卡片在浏览器中可见并能完成「绑定 → 显示主机码 → 轮询到令牌」的交互（人工或截图验证，若无法自动化则明确写「未验证」）。

## T8 e2e 验收（依赖 T4、T5、T7）

**路径**：`scripts/e2e/**`、`docs/ACCEPTANCE.md`
**内容**：在 rig 中用 DSH 0.2.3-alpha.4 + 临时 `DSH_HOME` + `DNS_PROVIDER=fake` + 本地 ACME（Pebble 或等价）把「主机码绑定 → 地址上报 → DNS → 证书 → 改三行 → 手机端页面流程」跑通；输出逐条验收结论。
**验收**：契约 §5 状态机与下列清单逐条给出「通过/未通过/未验证 + 证据」：新用户从绑定到手机可访问全程不改配置；地址变化后 DNS 更新；三行配置保留其他键；未登录访问只能看到登录页且 `/api` 拒绝；一个令牌改不了其他主机；服务器不可用时已生效监听不受影响。

## T9 部署与运维（依赖 T8）

**路径**：`deploy/**`、`docs/DEPLOY.md`
**内容**：Dockerfile / compose（server + Postgres）、环境变量清单、阿里云/DNSPod 配置步骤、`dsh.<域名>` 委托与 PSL/提额说明、备份与恢复、日志与审计查询、ICP 备案提示、升级 DSH 版本的检查清单。
**验收**：`docker compose config` 通过；在全新临时目录 `docker compose up` 后 `curl /v1/healthz` 返回 200；文档中的每条命令在文档里给出预期输出。

## 通用验收门禁（每个任务都要满足）

1. 交付时贴出**验收命令的结论行**（退出码 + 关键计数），不要贴整屏日志。
2. 改动超过 200 行或触碰安全关键路径（鉴权、令牌、签名、DNS 写入、配置改写）的任务，lead 会另派一个**不同厂商模型**的评审代理只看 `git diff`。
3. 任何「未验证」项必须写明原因与验证方法，不得写成通过。
