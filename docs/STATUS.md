# 项目状态

更新：2026-12-11 18:25（Asia/Shanghai）

## 已完成（P2 MVP 全量）
- 阅读 `docs/DeepSeek Harness 远程控制 PWA 方案调研.docx`，确认项目愿景与方案 D
- 核实目标版本 DSH **0.2.3-alpha.4**（本机 0.2.2-rc.5 无「远程连接」与 `connection.authentication`）
- 决策确认：方案 II 官方远程连接直通；邀请码 + 设备密钥 + Passkey；一手机多主机；主机码扫码绑定；服务器在大陆（阿里云/DNSPod 优先）；服务器有 IPv6 出网，探测默认服务器直连
- **T0** 底座 + shared（148 导出）｜**T1** config-editor spike（33 断言）｜**T2** 领域/数据（12 仓库 + 迁移）｜**T3** DNS 适配（阿里云 v1 / DNSPod TC3 / fake / 权威 NS 直查）｜**T4** 路由 + direct 探测 + CSP + 限流｜**T5** 手机端 4 页｜**T6** 插件 core（状态机/地址监视/登记/ACME/配置计划）｜**T7** DSH 适配层 + 设置卡片（5 条 Fetch 路由）
- **T8（`2253c8b`）**：116/116 e2e 断言全过（含软件认证器真 WebAuthn）；修 2 个真 bug：签名须 one-shot `crypto.verify(...,{dsaEncoding})`（`identity.ts:131-137`，**勿改回**）、`userHandle:null`（`shared/webauthn.ts:116`）；`docs/ACCEPTANCE.md` 10 项全过 + 人工清单 20 条
- 评审修复闭环：T6 六项｜T3 五项｜**T7 四项（`4b9866c`）**：Fetch 路由请求围栏（POST+JSON+同源 Origin，非 JSON/跨站 → 403）、`revokeAllDevices` 需 `{confirm:true}`（缺则 400 `confirm_required` 且不动凭据）、dispose/refresh 竞态（`#disposed` + 串行队列）、错误固定文案 + `scrubSecrets()` 日志脱敏、凭据轮换后回读校验（`isBrowserSessionSecretRecord`）
- **T9（`e510de6` + 本轮）**：部署工件齐备并**已在服务器跑起来**——本机 `linux/amd64` 构建 → `docker save | ssh docker load` → `deploy.sh --no-build`；服务器冒烟 **24 passed / 0 failed**；server uid 1000、内存上限 512 MiB / 256 MiB 生效、`.env` 600；容器 IPv6 出网实测通（NAT66）

## 2026-12-11 架构转向：IPv6 直连 + 本地 CA（取代 AK/DNS）

用户决策：**不接 DNS、不要 AK**（2026-12-11 再次确认保持该方案，不改走 AK/子域/路径挂载）。主机由手机直连 `https://[<ipv6>]:<port>/`，证书改由用户电脑上的本地私有 CA 签发（IP SAN），CA 公开证书经注册服务器下发到手机安装一次。契约 `docs/CONTRACTS.md` §15。

**已完成的实测依据**
- DSH 主机端源码无 `webauthn`/`passkey`/`serviceWorker`/`crypto.subtle` → 主机端不要求域名 origin。
- `parsePublicUrl` 接受 IPv6 字面量；`isBindAddressAuthority()` 自动给绑定地址补方括号 → 绑到该 IPv6 时 `Host: [ipv6]:port` 天然放行，**无需写 trustedHosts**。
- Let's Encrypt IP 证书仅 6 天且不支持 DNS-01（需 http-01/tls-alpn-01 + 公网 80/443）→ 不适合家宽。
- node-forge 生成 CA + IPv6 IP SAN 叶子证书；Node TLS 以 IP 字面量校验通过（`authorized=true`），未装 CA 时 `UNABLE_TO_VERIFY_LEAF_SIGNATURE`。

**注册站部署说明（无需 AK）**：
- 通过已有 HTTPS 反代（如 Caddy 自动续期 Let's Encrypt 证书）暴露 `https://api.<域名>`；
- 若反代运行在容器内，将服务绑定到宿主桥接地址（`.env`：`PUBLIC_URL=https://api.<域名>`、`DSH_BASE_DOMAIN=<域名>`、`TRUST_PROXY=1`、`HOST_BIND=<bridge-ip>`）。

**转向改造已全部提交并上线**
- `cc60bec` 契约 §15 → `9025409` 服务端（`DNS_PROVIDER=none`、`DeviceHostSummary.ipv6/hasCa`、迁移 005 `hosts.ca_pem`、`GET /v1/hosts/{id}/ca.pem`）→ `daa23d4` 手机端（按 `ipv6`+`port` 构造 URL、自检走 IP、「安装根证书」入口）→ `d4d3993` 插件本地 CA（`ca.pem`/`ca-key.pem` + 90 天 IP SAN 叶子、`publicUrl=https://[ipv6]:port/`、地址变化重签、上报 `caPem`、降级 `ca_error`）→ `6331394` 地址变化重签修复 + e2e 硬断言。
- **地址变化重签缺口（已修）**：`#reissueForAddress` 过去把新地址写进 manager 后又调 `#ensureCertificate()`，后者用仍是旧值的 `monitor.appliedAddress` 覆盖 → 叶子 SAN 停在旧地址（手机连新地址报 `CERT_ALTNAME`）。现由参数透传；localca e2e 054–062 硬断言覆盖（SAN 含新不含旧、监听行同步、仅用 `ca.pem` 校验通过）。

**用户侧唯一新增动作**：手机安装一次根证书（iOS 还需在「证书信任设置」开完全信任）。

## 2026-12-11 部署记录（IPv6 直连版）
- 本机 `docker buildx build --platform linux/amd64` → `docker save | ssh docker load` → tag `dsh-link-server:local`。
- `.env` 切 `DNS_PROVIDER=fake → none`。
- 验证：`hosts.ca_pem` 列存在、`schema_migrations` 含 `005_host_ca.sql`、`healthz` 返回 `{"ok":true,"version":"0.1.0"}`、冒烟 **24 passed / 0 failed / 0 skipped**。
- **门禁 bug（已修）**：`deploy.sh` 的 healthz 探针曾硬编码 `127.0.0.1:8080`，而自定义 `HOST_BIND` 下回环不可达 → 改为从远端 `.env` 读取 `HOST_BIND`/`HOST_PORT`。

## 2026-12-11 §16 修复完成

- t20 修复评审全部 6 处（`531de36`）：IndexedDB 统一 `openDshLinkDatabase()` v2（幂等建三 store，v1→v2 保留设备密钥——**消除了踢老用户的回归**）、`unauthorized` 恢复触发（页面层 SessionState + 无本地令牌时兜底取密文）、首页导入后登记公钥、无条件清 `#bootstrap` fragment、捕获 rejection、插件逐设备加密容错。
- 门禁：**932 tests / 55 files**、typecheck 0、lint 0；localca e2e 修复后复跑仍 **101/0**；`pnpm-workspace.yaml` 补 `allowBuilds`（拒绝四个依赖的构建脚本，修复 pnpm 11 pristine 安装即失败的环境缺陷）。
- **部署**：本机重建 amd64 镜像 → `docker save | ssh load` → `deploy.sh --no-build` **exit 0** → 冒烟 **24/0/0** → 迁移 `006_device_bootstrap.sql` 已应用（`devices.bootstrap_public_key` 列 + 密文表就位）。
- 附带更新契约 §16.4（恢复触发定稿：跨域无法探测 401，以「服务端有无密文」为唯一可靠信号）。

## 2026-12-11 部署事故经验
- **现象**：首次在低内存（1.6 GB）主机上直接运行 `docker compose up -d --build` 导致 OOM，sshd 被挤出内存失联。
- **恢复**：经云控制台重启恢复，`/opt/dsh-link/deploy/.env` 与数据卷完好，无数据损失。
- **根因与护栏**：服务器端构建。`deploy.sh --no-build` 现先 `docker image inspect` 再显式 `compose up -d --no-build`（compose 遇缺镜像会**静默回退构建**）；文档 `docs/DEPLOY.md` §3.1 记录流程与内存自检。
- **教训**：任何会在小内存主机上跑构建/解包的步骤，先看 `free -m`；跨架构导入必须显式 `--platform linux/amd64`（本机 arm64 → 服务器 x86_64）。

## 2026-12-11 18:40 契约 §16：启动令牌复用（消除「IP 变化重新配对」）

用户决策：**两步都做**（手机存令牌 + 设备公钥密文中转）。`59312c9` 已提交契约与 shared schema。

**源码级核实结论（`/tmp/dsh-023`，推翻了我先前两处判断）**
- ❌ 我曾说「DSH 没有批准机制、owner 批准是我们的设计」→ **错**。DSH 自带 `PairingRequests` + `/pairing/*` + owner `decidePairing` + 一次性 QR 票据（120s）。
- ❌ 我曾说「IP 变化必须重新配对」→ **错**。启动令牌与 authority **无关**，只是重载监听不变、**进程重启才变**。
- ✅ Web UI **接受** `?token=` 铸出的 `dsh-auth-*` cookie：两个 provider 注册进同一条 `webserver/authorize` 准入链（`rpc-host.ts:87-97`），`/api` 路由 `auth:'required'` 遍历所有 provider（`authentication.ts:41-56`）。
- ✅ `loginUrl()` 返回的就是同一个进程令牌（`remote/src/index.ts:195-205,232-238`），**绕过 owner 批准**、可复用。
- ✅ 不存在「免认证」配置：`auth` 只按路由写在代码里；唯一匿名面是 `/`、`/connect`、`/pairing/*`。
- ⚠️ **有意偏离官方指引**：源码注释要求令牌 *"never persist or log it"*（`remote/src/index.ts:230-231`）；本方案明文令牌存手机 IndexedDB（设备私钥同级保护）+ 主机内存，服务器只存端到端密文。

**设计修正**：不能用既有 ECDSA P-256 设备密钥做 ECDH（WebCrypto 算法不匹配 + usages 不可改）→ 改为**新增 RSA-OAEP-256/2048 密钥对**（无 HKDF/临时密钥/iv/tag；明文上限 190 字节 ≫ 43 字符令牌）。

**进行中（三路并行）**：t16 服务端（迁移 006 + 4 路由）｜t17 插件（捕获令牌 + 加密上报 + 卡片 QR）｜t18 手机端（RSA 密钥 + 令牌存储 + 自动恢复）。

## 2026-12-11 20:00 §16 实现 + e2e 完成；评审发现 6 处缺陷（t20 修复中）

**已完成**：`48db027` 三路实现（server/plugin/web）→ `fb62678` e2e 34 条硬断言。全量门禁 **906 tests / 53 files**、typecheck 0、lint 0；`run-localca-e2e.sh` **101 passed / 0 failed**（lead 独立复跑）。
- e2e 关键证据：地址变化后旧令牌打新 authority `/?token=` → **303** + 新 `dsh-auth-*` cookie → `/api` 200，`/pairing` 计数 **0**；进程重启后新令牌解密闭环恢复；`device_bootstrap_ciphertexts`/`devices`/`hosts` 全列无令牌明文（PGlite 直查）。

**对抗式评审（同厂独立上下文，真·异厂不可用——本会话只有 opencode-go 一家）结论：6 处需修**
1. **IndexedDB 版本冲突（严重回归）**：`key-store.ts` v1 只建 `keys`，`bootstrap-key.ts`/`bootstrap-store.ts` 各自开 v2 只建自己的 store → 老用户 `VersionError` 被踢回邀请码页；`bootstrap-keys` 可能永不创建 → 公钥永不登记。修法：`key-store.ts` 统一 `openDshLinkDatabase()` v2 幂等建三个 store。
2. `unauthorized` 恢复无触发点（`resolveOpenUrl` 支持，但无调用方传 true）。
3. 首页扫码导入后不调 `ensureBootstrapKey`（仅 host-detail 调）→ 公钥登记链路断。
4. 未登录路径不清 `#bootstrap` fragment → 令牌留地址栏/历史。
5. `host-detail.ts:297` `importBootstrapLink` 未捕获 rejection。
6. 插件批量加密：一个坏公钥 → 整批失败 → 该主机所有设备中转失效（应逐设备容错）。
- 评审确认通过项：令牌泄漏面、越权（双门禁/整批校验/跨主机 404）、密码学参数（DER SPKI 经 `createPublicKey`）。
- 已构建的镜像含上述 bug，**作废**；t20 修复后重建再部署。

## 门禁基线（2026-12-11 18:20）
- `pnpm -w test` **780 passed / 45 files**（§16 前）；`pnpm -w typecheck` exit 0；`pnpm -w lint` exit 0
- `run-e2e.sh` 116 passed / 0 failed（ACME 路径）；`run-localca-e2e.sh` **67 passed / 0 failed**；t7 rig 48/0；公网 smoke 24/0/0
- shared 包：6 files / **220 tests**（含 §16 的 17 例）

## 进行中 / 待办
1. **§16 三路开发**（t16/t17/t18 并行中）→ 完成后：全量门禁 → e2e（含地址变化零批准、进程重启零明文）→ 1 轮异厂评审 → 重建镜像（迁移 006）→ 部署
2. **真机人工验收**：`docs/ACCEPTANCE.md` §4 的 20 条（卡片 UI、真实浏览器 WebAuthn、装根证书后直连 IPv6）
3. 建议保存 `/opt/dsh-link/deploy/.env`（含随机 `ADMIN_TOKEN`/`SESSION_SECRET`；丢了只能重置，已登录设备全部失效）
4. 小遗留：`deploy.sh` 护栏硬编码 `dsh-link-server:local`，与 `DSH_IMAGE_TAG` 不一致时误报（失败方向安全）

## 环境备忘
- Node 24：需 Node >= 24.22.3（系统低版本 Node 不可用）
- pnpm：使用 pnpm 11+
- 若 `~/.npm` 存在权限问题：用 `npm --cache /tmp/dsh-link-npm-cache` 或直接用 pnpm
- registry：可使用 `https://registry.npmmirror.com`
- 测试 rig：`/tmp/dsh-rig`（端口 39080/39081/39082/39090）
- 本地开发/测试不得读写用户真实的 `~/.dsh` 或干扰正在运行的桌面版 DSH
- 本机 docker 构建需写 `~/.docker/buildx/activity`
- git：子代理不得 commit/checkout/stash/reset，由 lead 统一提交

## 服务器备忘
- 部署目录默认 `/opt/dsh-link`；数据卷 `dsh-link_db-data`；镜像标签 `dsh-link-server:local`
- 若主机同机部署了其他服务占用 80/443，将本服务绑定到 `HOST_BIND`（回环或 Docker 桥接地址）并由既有反代转发
- 大陆网络对部分 IPv6 目标做路径过滤（Cloudflare/Google 的 443 超时，ICMPv6 与 80 正常）——探测超时先怀疑路径
