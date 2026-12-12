# dsh-remote-pwa

手机用**官方 DSH Web UI（装成 PWA）**，经公网 IPv6 直连你电脑上的 DeepSeek Harness。登记服务器只负责「找到地址」和「签发证书」，不经手会话流量。

- 方案与边界：[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- API / 数据 / 端口 / 状态机 / 配置 / 环境变量：[`docs/CONTRACTS.md`](docs/CONTRACTS.md)
- 部署与自托管指南：[`docs/DEPLOY.md`](docs/DEPLOY.md)
- 任务单与验收标准：[`docs/TASKS.md`](docs/TASKS.md)
- 当前进展与环境备忘：[`docs/STATUS.md`](docs/STATUS.md)

## 自部署快速配置

仓库不含任何具体域名或服务器地址，部署者通过以下模板自行配置：

1. **本地部署目标配置**：复制 [`deploy/deploy.env.example`](deploy/deploy.env.example) 为 `deploy/deploy.env`（已 gitignore），填入你的服务器 SSH（`DSH_DEPLOY_HOST`）、注册站公网地址（`PUBLIC_URL`）、基础域名（`DSH_BASE_DOMAIN`）和绑定地址（`HOST_BIND`）。
2. **服务端环境变量**：参考 [`deploy/.env.example`](deploy/.env.example)（或由 `./scripts/deploy/deploy.sh` 首次自动生成含随机密钥的 `deploy/.env`）。
3. **反向代理配置**：参考 [`deploy/Caddyfile.example`](deploy/Caddyfile.example) 接入你的域名与 HTTPS，完整步骤见 [`docs/DEPLOY.md`](docs/DEPLOY.md)。

## 包

| 包 | 说明 |
|---|---|
| [`packages/shared`](packages/shared) `@dsh-link/shared` | 契约包：zod schema、纯函数（IPv6/码/地址选择）、端口接口。零 I/O、仅依赖 `zod` |
| [`packages/server`](packages/server) `@dsh-link/server` | 登记服务（身份、主机、DNS 适配、探测转发、审计） |
| [`packages/web`](packages/web) `@dsh-link/web` | 手机端静态站点（邀请码、Passkey、绑定、主机列表） |
| [`packages/dsh-link`](packages/dsh-link) `dsh-link` | DSH 插件（Host 半边 + 设置卡片） |

依赖方向只允许 `server/web/dsh-link → shared`。

## 环境

- Node **≥ 24.21**（`.nvmrc` 未固定；本机用 DSH 自带 Node 24.21.0）
- pnpm 11
- 安装：`pnpm install`
- 类型检查：`pnpm -w typecheck`（会先构建 `shared`）
- 测试：`pnpm -w test`（vitest，单根项目，测试位于 `packages/*/test/**/*.test.ts`）
- Lint：`pnpm -w lint`
- 构建：`pnpm -w build`

### macOS + DSH 自带 Node 的注意事项

DSH 的 Node 二进制带 hardened runtime 签名，**无法 `dlopen` npm 上其它签名的原生模块**。
vitest 5 经 rolldown 加载原生绑定，因此根目录固定安装了 `@rolldown/binding-wasm32-wasi`，
让 rolldown 走 WASI 回退（启动时有 `ExperimentalWarning: WASI` 属正常）。这使 `pnpm -w test`
在受限的 Node 上也能运行；若日后换用普通 Node，可移除该依赖。
