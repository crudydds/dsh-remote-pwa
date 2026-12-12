# T7 接线实测：dsh-link ↔ DSH 0.2.3-alpha.4

> 环境：临时 `DSH_HOME=/tmp/dsh-rig/home`、rig Node v24.24.0 (darwin-arm64)、dsh 0.2.3-alpha.4。
> 复现：`scripts/rig/run-t7.sh`，**43 项断言全部通过，退出码 0**；证据在 `/tmp/dsh-rig/logs/t7/`。
> 全程未触碰真实 `~/.dsh` 与桌面版实例。

## 结论摘要

| 问题 | 结果 |
| --- | --- |
| 插件能否被 Loader 挂载 | 能。`dsh-link` 行通过 `--patch` overlay 插入，无 entry 失败、无 client bundle 失败 |
| Host 半边是否改写三行 | 是。`configEditor.edit()` 把 `webserver`/`web-runtime`/`connection` 三行整行写入 profile patch，其余键保留 |
| 是否重启进程 | 否。pid 不变；旧监听关闭、新监听 `[::1]:39082` 提供 HTTPS → 401 |
| Remote 方法（§13.2） | 是。`POST /api/dshLink/status` 带 cookie → 200 + `{ok,action,data,at}`；无 cookie → 401 |
| 路由自愈（§13.3） | 是。两次 `edit()` 之后路由仍可用（`refresh()` 每次 edit 后重建，另有 30s 看门狗） |
| Client bundle | 是。`window.__DSH_BOOT__` 含 `dsh-link` 行；combo 路由 `plugins/??dsh-link/client.js&rev=…` 带 cookie → 200 |

## 触发方案（可复现）

1. 构建：`tsc -p packages/shared/tsconfig.build.json`、`tsc -p packages/dsh-link/tsconfig.build.json`（输出 `dist/`，与仓库其他包一致）。
2. 临时 `DSH_HOME`：`scripts/rig/setup.mjs`；profile patch **只写一行** `webserver`（`host: ::1`、`port: 39080`、无 `tls`），
   使「插件写入证书 + 换端口」成为可断言的变化。
3. 预置 `$DSH_HOME/dsh-link/`：`state.json`（`state: ready` + 主机身份 + 远期 `certificate`）、`host-token`、
   `cert.pem`/`key.pem`（本次 `openssl` 新签，SAN = `IP:::1` + DNS `t7.dsh-link.test`）。
4. overlay `--patch` 插入插件行：`config: { server: https://127.0.0.1:1, port: 39082, interface: lo0 }`。
   `lo0` 没有全局 IPv6 → 地址监视只标记 `no_ipv6`，不动已生效配置。
5. 启动 `dsh --profile web --patch <overlay> --no-open --host 127.0.0.1 --port 39080`；
   用 `/connect?token=` 换 cookie（换绑后要在 `https://[::1]:39082` 上重新换，cookie 按协议+Host 签发）。

## 断言（43 项，分类）

- 构建/环境 5：dist 入口、client bundle 存在、rig node ≥24.22、dsh 版本。
- 挂载 4：profile patch 初始 1 行、插件已 link、起的监听、进程存活；日志无 client bundle 失败、无 `dsh-link` 报错。
- 三行写入 9：行集合恰为 `webserver web-runtime connection`；`compression` 三键保留；`host: ::1` 保留；
  `port: 39082`；`tls.certFile`/`keyFile` 为状态目录绝对路径；`publicUrl: https://[::1]:39082/`；`trustedHosts` 含 FQDN。
- 监听迁移 2：`https://[::1]:39082/` → 401；`http://[::1]:39080/` → 000（已关闭）。
- Remote 路由 7：cookie 获取、无 cookie 401、status 200、payload `state=ready`、`publicUrl`、`host.fqdn`、
  probe 在服务不可达时返回 JSON 502（不是崩溃）。
- 客户端 10：HTML 含 `__DSH_BOOT__`；boot 图含 `"dsh-link"` 行与 `dsh-link/client.js`；
  combo 路由 200 + `text/javascript`；bundle 含 `__ModuleLoader__.load`、两个 `id: 'dsh-link'`、
  不含 `require('@deepseek-ai…')`、只用 `require('react')`。
- 清理 3：进程消失（`pgrep` 为空）、两个端口无监听。

## 与源码不符 / 需要记住的点

1. **`ctx.interval` 会抛错**：未 `inject` 就读取服务属性时 Cordis 报
   `cannot get property "timer" without inject`（首次实测插件在 `apply` 中 FAILED）。已改为
   `ctx.get('timer')?.interval(...)`，无 timer 行时回落 `setInterval`。
2. **bundle 的真实路由是 combo 形式**：`/plugins/??dsh-link/client.js&rev=<rev>`，
   不是 `/plugins/dsh-link/client.js`（后者 404）。任务书里的 `??` 就是这个意思。
3. **DSH 默认日志级别过滤 info**：插件的 `logger.info/debug` 不出现在 `dsh.log`，只有 error 会。
   因此「已激活」不能靠 info 日志断言，靠三行写入 + 路由 200 证明。
4. **`edit()` 是整行替换**：`change` 返回的必须是完整 config（spike 结论在真实插件里同样成立）。
5. **`ctx.get('webStartup')`** 仍是 `!!js` 取值的唯一安全来源（`connection.trustedHosts` 求值需要它）；
   写回字面量后 `--trusted-host` 对该行失效（spike 已记录，本插件接受）。

## 未能验证 / 留给 T8

- **非 owner 403**：rig 只有一个 owner 主体，无法构造第二个 principal；403 由框架在路由分发前返回，未实测。
- **`revokeAllRemoteSessions` 的重载效果**：`edit(entry, c => c)` 在配置未变时被 DSH 视为 no-op，
  预期不会真正重载；已按 §13.4 降级（响应带 `restartRequired: true`，卡片提示重启 DSH），未端到端实测。
- **真实 ACME / DNS / 登记服务**：rig 用预置 `ready` 状态与不可达的 `server`，签发链路未跑。
- **卡片渲染**：无浏览器；只对纯函数与浅渲染做了单测（`test/client/card.test.ts`），DOM 交互需人工验收。
- **信息级日志**：`LOG_LEVEL` 是否可通过环境变量打开未测（不影响功能）。

## 附注（T7 评审修复）：Fetch 路由 owner 门禁的源码出处

评审问题 #1 指出「框架强制 owner」此前只是注释断言。核对 0.2.3-alpha.4 解包源码（`/tmp/dsh-023`）后确认：
**框架确实强制 owner**，出处与关键代码（`dsh-client-connection/src/rpc-host.ts:157`，精确 Fetch 路由分发处）——

```ts
fetch: (request, peer) => {
  const pathname = new URL(request.url).pathname
  const route = this.fetchRoutes.get(pathname)
  if (route?.methods.has(request.method) === true) {
    if (peer.principal.kind !== 'owner') return Promise.resolve(new Response('forbidden', { status: 403 }))
    return route.fetch(request)
```

配套两条事实决定了插件侧怎么写：

1. `dsh-client-connection/src/index.ts:126-140` —— `/api` 前缀路由以 `auth: 'required'` 挂载，peer 来自 WebServer 认证；
   因此**匿名 POST 在到达 handler 前就是 401**（不是 403）。rig 里「匿名 POST → 401」即此层。
2. `dsh-client-connection/src/rpc.ts:160` —— `ConnectionFetchRoute.fetch` 的签名是
   `(request: Request) => Promise<Response>`，**不向 handler 暴露 peer/principal**，所以 handler 无法自行判定 principal，
   只能复核请求形态。

据此采用双层门禁：框架管 principal（上面第 157 行），handler 管请求形态（`remote.ts` 的 `admitRequest`：
`content-type: application/json` + 无 `Sec-Fetch-Site: cross-site` + 有 `Origin` 时必须与 `Host` 同源）。
后者挡的是 simple-form CSRF —— 表单无法发送 `application/json`。上游同名围栏见
`dsh-client-connection/src/api-request-trust.ts:121-151`。
`revokeAllDevices` 另有请求体二次确认 `{"confirm": true}`（缺失 → 400 `confirm_required`，不触碰凭据）。
