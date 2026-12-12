# Spike：用 `ctx.configEditor` 热改 `webserver` / `web-runtime` / `connection`

> 实测环境：DSH **0.2.3-alpha.4**（npm `@deepseek-ai/dsh`）、Node v24.24.0（darwin-arm64）、macOS。
> 全程使用临时 `DSH_HOME=/tmp/dsh-rig/home` 与端口 39080/39081/39090，未触碰桌面版与 `~/.dsh`。
> 复现：`scripts/rig/run-spike.sh`，**33 项断言全部通过，退出码 0**；证据在 `/tmp/dsh-rig/logs/`。

## 结论摘要

**有条件可行。** `ctx.configEditor.edit(entry, change)` 能作用于这三行，并且**只重载这三行、不重启 dsh 进程**（pid 不变）：

| 问题 | 结果 |
| --- | --- |
| 能否编辑三行 | 能。`entries()` 的 id 就是 `webserver` / `web-runtime` / `connection` |
| 进程是否存活 | 存活，pid 不变；228 个 Loader 条目中**没有任何一个 fiber 被重建**（含 webserver 自身与其依赖方） |
| 是否真的换绑 | 是。`[::1]:39081` 提供 HTTPS，旧的 `127.0.0.1:39080` 已关闭 |
| `getAdvertisedUrl()` / `protocol` | `https://[::1]:39081/` / `https:` |
| 非法配置 | 回滚：schema 拒绝时不写文件；启动失败时文件恢复原内容并重新拉起旧行 |
| 已建立的 WebSocket | **被断开**（`/api/remote.mux` 在重载瞬间 close 1006） |

“有条件”指：`change` 必须**返回整行完整 config**；`webserver` 重载会断开所有现存连接；每次 `edit()` 都是一次全量 profile 重组。

## 确切做法（可直接复用）

```js
export const inject = ['configEditor']            // 只注入 configEditor；webServer/webApp 用 ctx.get 懒读，
                                                   // 否则 webserver 重载会把你的插件一起重启
const byId = id => ctx.configEditor.entries().find(e => e.options.id === id)
const { current: _, ...rest } = {}                // （示意）current 是原始 config，含 { __jsExpr } 节点

// 1) webserver：整行展开后覆盖三个键，compression* 原样保留
await ctx.configEditor.edit(byId('webserver'), current => ({
  ...current,
  host: '::1', port: 39081,
  tls: { certFile: '/abs/certs/server.pem', keyFile: '/abs/certs/server-key.pem' }, // 必须绝对路径
}))

// 2) web-runtime：只改 publicUrl，openBrowser 的 !!js 表达式原样带回
await ctx.configEditor.edit(byId('web-runtime'), current => ({ ...current, publicUrl: 'https://[::1]:39081/' }))

// 3) connection：trustedHosts 原值是 { __jsExpr: 'ctx.webStartup.trustedHosts' }，不能直接展开
const flagHosts = ctx.get('webStartup')?.trustedHosts ?? []          // 用 ctx.get，不能用 ctx.webStartup（无 inject 会抛错）
await ctx.configEditor.edit(byId('connection'), current => ({ ...current, trustedHosts: [...flagHosts, 'spike.example.test'] }))
```

- 触发方式不要挂在 `ctx.webServer` 路由上（WebServer 实例销毁时路由随之消失）；实验插件用独立的 `127.0.0.1:39090` 控制端口。
- 证书：`openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=spike.local -addext "subjectAltName=IP:::1,IP:127.0.0.1,DNS:spike.example.test" -keyout server-key.pem -out server.pem`
- 三个 `edit()` 串行执行即可，单次约 0.27 s，`edit()` 在 `edit()` 返回后才算完成（Loader 对账结束）。

## 逐条观测结果

**a. 可编辑性 / id / `current` 与 `inherited` / `!!js` 表现**
- `entries()` 返回 226 个条目，三行 id 即 `webserver`、`web-runtime`、`connection`（无前缀、无分组）。
- 编辑前三行在 profile 的 `cordis.patch.yml` 中**没有任何覆盖项**（`override: {}`，`inserted: false`），所以 `current === inherited`，内容为 bundle 层原始 config。
- `!!js` 以普通对象 `{ "__jsExpr": "<源码>" }` 出现，共 6 个：`host`、`port`、`tls`（webserver），`publicUrl`、`openBrowser`（web-runtime），`trustedHosts`（connection）。`change` 拿到的是**未求值**的原始值。
- 例：`webserver.current = { host: {__jsExpr: "ctx.webStartup.host ?? '127.0.0.1'"}, port: {__jsExpr: "ctx.webStartup.port ?? 3080"}, tls: {__jsExpr: "ctx.webStartup.tls"}, compression: 'gzip', compressionLevel: 1, compressionThresholdBytes: 1024 }`。

**b. `change` 返回什么 / 落盘形态 / `!!js` 是否损坏**
- 必须**返回整行完整 config**（整行替换语义）。只返回被改的键会让其余键丢失（webserver 的 `host`/`port` 是必填，会直接被 schema 拒绝）。
- 落盘后每行是一份**完整副本**（`override === current`），不是稀疏覆盖；未触碰的键与 `!!js` 表达式都保留。
- 编辑前后 `cordis.patch.yml` 的 diff（头部注释保留，文件权限 `0600`）：

```diff
-[]
+- id: webserver
+  name: "@deepseek-ai/dsh-host-webserver"
+  config:
+    host: ::1
+    port: 39081
+    tls:
+      certFile: /tmp/dsh-rig/certs/server.pem
+      keyFile: /tmp/dsh-rig/certs/server-key.pem
+    compression: gzip
+    compressionLevel: 1
+    compressionThresholdBytes: 1024
+- id: web-runtime
+  name: "@deepseek-ai/dsh-web-app"
+  config:
+    publicUrl: https://[::1]:39081/
+    surfaceContext: true
+    openBrowser: !!js ctx.webStartup.openBrowser
+    printUrl: true
+- id: connection
+  name: "@deepseek-ai/dsh-client-connection"
+  config:
+    trustedHosts:
+      - spike.example.test
```

- `openBrowser: !!js ctx.webStartup.openBrowser` 原样写回，**未损坏**。
- 注意 `trustedHosts`：原值是 `!!js` 表达式，被求值后写成了字面量列表，**从此不再跟随 `--trusted-host` 启动参数**（见“坑”）。

**c. 重载范围 / 进程 / 监听 / 事件**
- 进程：pid 44210 → 44210（第一轮）及后续各轮均不变；spike 插件的 `apply` 只执行 1 次。
- 重启的插件：对 228 个条目比较 fiber uid，**保留下来的 227 个 uid 全部未变**，包括 `webserver`、`web-runtime`、`connection`、`authentication-token`、`web-startup`、所有 `ui-*`、`session`、`agent`、`agent-loop`、`llm*`。webserver 是在**同一 fiber 内原地更新配置**（Loader `_patchContext → fiber.update`），不是销毁重建。
- 唯一被重建的是 `@deepseek-ai/dsh-host-directory-picker-browse`：它在 bundle 的 `insert` 列表里**没有 id**，每次重组都拿到新的随机 id（如 `9fe4f00f → ca64c352`），等于被删掉再加回来。这是 DSH 自身行为，与改哪一行无关。
- 监听：`curl -k -6 https://[::1]:39081/` → 401（HTTPS 握手成功、证书链可取）；`http://127.0.0.1:39080/` → 连接被拒（旧监听已关）。
- `ctx.webApp.getAdvertisedUrl()` → `https://[::1]:39081/`；`ctx.webServer.protocol` → `https:`；`getOrigin()` → `https://[::1]:39081`。
- 事件：3 次 `edit()` 共发出 **8 次 `app-boot/config-reload`**（每次 edit 先按现有 patch 对账一次、写入后再对账一次，HMR 监听到文件变化还会再对账）。同时每次都对全部约 225 个条目发一轮 `loader/partial-dispose`（共 590 条，`active=true`），但 uid 不变即并未真正重启。

**d. 非法配置是否回滚**
- `host: '::'`：被 schema 当场拒绝，`edit()` reject，报错 `webserver: host "::" is an unspecified (wildcard) address ...`；patch 文件 md5 不变，Loader 未动。
- 证书文件不存在：schema 放行 → 写盘 → 对账时 webserver 行启动失败 → `edit()` reject，报错 `webserver: cannot read tls.certFile /tmp/dsh-rig/certs/missing.pem: ENOENT`；**patch 文件恢复为编辑前内容**（md5 相同），webserver 用旧配置在同一 fiber（uid 95）内重新激活，`[::1]:39081` 的 HTTPS 仍可用，进程存活。
- 即：失败时文件与运行态都能回到编辑前，调用方拿到的是自己这次写入的 rejection。

**e. WebSocket 与会话**
- 实测：重载前用 `/connect?token=` 换取 API cookie 并连上 `ws://127.0.0.1:39080/api/remote.mux`；触发 webserver 编辑的同一时刻 **WS close（1006）**。原因在源码：WebServer 销毁时 `closeAllConnections()` 并显式 destroy 所有 `upgradedSockets`。结论：**换监听必然断开所有已建立的连接**，前端必须重连。
- 进行中的 Agent 会话/轮次：**未实测**（rig 没有模型凭据，无法发起真实轮次）。旁证：`session`、`agent`、`agent-loop`、`llm-*`、`jobs` 等插件的 fiber uid 在重载前后均未变，即承载会话的插件没有被重启。
- 普通 keep-alive TCP 连接不足以作为证据：监听器空闲超时为 5 s，不重载也会被关。

**f. `trustedHosts` 生效**
- 加上 `spike.example.test` 后，带 `Host: spike.example.test` 的未登录请求 → **401**（通过围栏、要求认证）；带 `Host: evil.example` → **403**（被围栏拒绝）。编辑前 `spike.example.test` 是 403。
- 新监听上用新 cookie 的已认证请求 → 404（进入 API 桥接，而非 401/403）。

## 坑与注意事项

1. **整行替换**：`change` 必须返回完整 config；漏键即丢键。
2. **`!!js` 是 `{ __jsExpr }` 对象**：对它做展开/数组化会得到错误结果。需要实际值时用 `ctx.get('webStartup')`（直接读 `ctx.webStartup` 会报 `cannot get property "webStartup" without inject`）。
3. **字面量会冻结启动参数**：把 `trustedHosts` 写成字面量后，`--trusted-host` 对该行失效（`--host/--port/--tls-*` 同理）。可改为返回 `{ __jsExpr: "[...(ctx.webStartup.trustedHosts ?? []), 'x']" }`，编辑器会把单键 `__jsExpr` 映射重新写成 `!!js` 标量——此路径**本次未端到端验证**。
4. **每次 `edit()` 是一次全量重组**：约 0.27 s、两次对账、全体条目一轮 `partial-dispose`，且无批处理 API；三行需三次调用。先改 `webserver` 意味着监听先迁移，`publicUrl` 晚约 0.3 s 才更新。
5. **匿名 insert 行会被重建**（`directory-picker-browse`），每次 edit 都发生；dsh-link 自身的行务必带显式 `id`。
6. **触发器不能依赖 `ctx.webServer`**；插件也不要 `inject: ['webServer']`，否则会跟着重启。
7. **登录态不迁移**：cookie 按“协议 + Host”签发（`requestAudience(headers, secure)`），从 `http://127.0.0.1:39080` 切到 `https://[::1]:39081` 后旧 cookie 无效；而 web-runtime 每个进程只打印一次登录 URL（`ANNOUNCED_ROOTS`）。dsh-link 需要自己向用户展示新地址的登录方式。
8. **切换窗口内有短暂不可用**：旧监听先关、新监听后开；证书路径必须绝对路径且可读，否则整次写入被回滚。

## 未能验证项

- `trustedHosts` 以 `{ __jsExpr }` 形式写回（保留 `--trusted-host` 响应）的端到端效果。
- 进行中的 Agent 轮次在 webserver 重载期间是否受影响（无模型凭据）。
- 重载后通过 `webserver/entry-url` 重新获取带 token 的新登录 URL（仅从源码推断该事件只在启动时发一次）。
- `editRow()` / `insert()` / `remove()` 未测；本次只验证 `edit()`。
- 仅覆盖 `--patch` 覆盖层挂载 spike 插件的方式；通过 `install_bundle` 安装的等价性未测（`spike-plugin/cordis.patch.yml` 已备好）。

## 文件

- `scripts/rig/setup.mjs`：下载并校验 Node、安装 dsh、生成证书、初始化临时 `DSH_HOME`、链接 spike 插件、写 overlay。
- `scripts/rig/start.mjs`：前台启动 rig 内的 `dsh --profile web`（参数化端口）。
- `scripts/rig/spike-plugin/`：实验插件（控制端口 `GET /state`、`/apply`、`/bad-host`、`/bad-cert`）。
- `scripts/rig/probe-ws.mjs`：在重载期间保持一条已认证 WebSocket。
- `scripts/rig/run-spike.sh`：从零复现，退出码 0 表示通过。
