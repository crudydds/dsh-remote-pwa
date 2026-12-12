# DSH Link 部署与运维（T9）

目标：把 `@dsh-link/server`（注册服务器 + `/app/` 手机端页面）部署到你的 Linux 服务器（推荐 Ubuntu 22.04+ / Docker 24+ / IPv6 出网可用）。

> **说明**：默认采用 **IPv6 直连 + 本地私有 CA**（§5.5），因此**不需要 DNS 服务商凭据（AK）**，`DNS_PROVIDER=none`。只需把注册站域名（`api.<域名>`）指向服务器并配置 HTTPS 反代即可；手机侧只需安装一次根证书（§5.5.2）。

## 1. 拓扑与端口

```
手机 ──https──> api.<域名> (反向代理 / Caddy, 80/443) ──> <HOST_BIND>:8080 (server) ──> db:5432
手机 ──https──> [<主机 IPv6>]:<端口>  ── 直连用户电脑（不经过本服务器；证书由用户电脑上的本地 CA 签发）
```

- 本服务器**只有 API 与页面**；手机访问的用户主机是**用户自己电脑**，按 IPv6 直连，不经过这里。
- 若本机 80/443 已被既有反向代理占用：本服务只绑本机回环或宿主桥接地址（例如 `<docker-bridge-ip>:8080`——当反代运行在容器内时回环不可达），由现有反代加站点块转发。
  healthz 探针与冒烟都以 `.env` 的 `HOST_BIND`/`HOST_PORT` 为准（见 §3、§9）。
- `direct` 探测需要 IPv6 出网：compose 网络 `enable_ipv6`（`fd00:d5:1::/64`），主机
  `net.ipv6.conf.*.forwarding=1`，Docker 自动加 NAT66 伪装
  （`ip6tables -t nat -A POSTROUTING -s fd00:d5:1::/64 ! -o br-… -j MASQUERADE`）。
  **服务器实测**：容器内 TCP 到 `2400:3200::1:443`、`2606:4700:4700::1111:80` 通，伪装计数增长。
  ⚠️ 大陆网络对部分 IPv6 目标做路径过滤（实测 `2606:4700:4700::1111:443`、
  `2001:4860:4860::8888:443` 超时，而 ICMPv6 与 80 端口正常）——**探测某个具体主机超时可能是
  路径被拦，不是部署问题**；`PROBER_URL` 可改用独立探测节点绕开。

## 2. 服务器要求

| 项 | 要求 | 说明 |
|---|---|---|
| OS / Docker | Ubuntu 22.04+ / Docker 24+、Compose v2 | 推荐开启 Docker IPv6 |
| 内存 | ≥1 GB 可用；compose 限制 server 512m + db 256m | 低内存主机见 §3.1 |
| 磁盘 | ≥5 GB | 镜像 + 数据卷 |
| IPv6 出网 / 公网 IPv4 | 前者用于直连探测，后者给反代入口 | — |

## 3. 首次部署

先复制本地部署配置模板，填入你自己的服务器地址与域名（该文件已被 `.gitignore` 忽略，不会提交到仓库）：

```bash
cp deploy/deploy.env.example deploy/deploy.env
# 编辑 deploy/deploy.env，配置 DSH_DEPLOY_HOST / PUBLIC_URL / DSH_BASE_DOMAIN / HOST_BIND 等
./scripts/deploy/deploy.sh --no-build
# 或直接通过命令行参数覆盖：
./scripts/deploy/deploy.sh --host user@your-server --public-url https://api.example.com --base-domain dsh.example.com --no-build
```

脚本步骤与结论行：

1. `ssh -o BatchMode=yes` 预检 + `docker compose version`。
2. `rsync -az --delete` 同步（排除 `node_modules`/`.git`/`*.pem`/`deploy/.env`）。
3. **首次**生成 `/opt/dsh-link/deploy/.env`（600）：`SESSION_SECRET`/`ADMIN_TOKEN` 各
   `openssl rand -hex 32`、库密码 `openssl rand -hex 24`。**只打印路径、不打印内容**——请立刻
   保存该文件（丢了只能重置，已登录设备全部失效）。已有 `.env` 不覆盖。
4. `docker compose config -q`：预期静默、退出码 0。
5. `docker compose up -d --build`（**1.6 GB 主机请改用 `--no-build`，见 §3.1**）；旧镜像先打
   `dsh-link-server:previous` 供回滚。
6. 轮询 healthz ≤120 s，地址由服务器 `.env` 的 `HOST_BIND`/`HOST_PORT` 解析（例如
   `http://127.0.0.1:8080/v1/healthz` 或容器桥接地址）；预期 `{"ok":true,"version":"0.1.0"}`。
   当服务绑在非回环桥接地址时，**不要硬编码 `127.0.0.1`**。
7. 自检：`server` 内 `id -u`=**1000**（非 root）、`docker stats` LIMIT 为 `512MiB`/`256MiB`、
   `pg_isready` 通过。
8. `scripts/deploy/smoke.sh --ssh ...`：预期结尾 `SMOKE OK`。

手动等价：`cp deploy/.env.example deploy/.env && chmod 600 deploy/.env` 后
`docker compose -f deploy/docker-compose.yml config -q`（退出码 0）→ `up -d --no-build` →
`curl -fsS "http://$(sed -n 's/^HOST_BIND=//p' deploy/.env):$(sed -n 's/^HOST_PORT=//p' deploy/.env)/v1/healthz"`。
停止用 `... down`，删数据加 `-v`。

## 3.1 低内存主机：镜像必须本机构建后导入

> **经验**：在 1–2 GB 内存主机上直接跑 `docker compose up -d --build` 进行 pnpm 安装与 tsc 编译，
> 容易吃满内存并把 sshd 挤出内存导致 SSH 失联。
>
> **建议规则：低内存服务器上永不现场构建，统一本机构建镜像后导入部署。**

推荐流程（本机 Mac arm64 → 服务器 x86_64，**必须显式指定平台**）：

```bash
# 1. 本机构建 linux/amd64 镜像（QEMU 模拟；服务器零构建压力）
docker buildx build --platform linux/amd64 -f deploy/Dockerfile -t dsh-link-server:amd64 --load .

# 2. 导入服务器并打上 compose 期望的标签
docker save dsh-link-server:amd64 | ssh user@your-server \
  'docker load && docker tag dsh-link-server:amd64 dsh-link-server:local'

# 3. 免构建部署（脚本先确认镜像存在，再显式 --no-build）
./scripts/deploy/deploy.sh --host user@your-server --no-build
```

**护栏**：`deploy.sh --no-build` 在远端缺少 `dsh-link-server:local` 时**直接失败并打印上面三步**。
这一条是必需的——compose 的 `server` 服务带 `build:` 段，镜像缺失时 `up -d` 会**静默回退到
服务器端构建**。

部署前内存自检：`ssh user@your-server 'free -m'` 的 `available` 建议 ≥ 500 MB
（server/db 实际各约 50 MB，但 `docker load` 解包瞬间需要几百 MB）。

**已知局限**：护栏硬编码检查 `dsh-link-server:local`，而 compose 实际用
`dsh-link-server:${DSH_IMAGE_TAG:-local}`。若在 `.env` 里改过 `DSH_IMAGE_TAG`，护栏会在镜像其实
存在时误报——失败方向是安全的（只拒绝部署，不会触发服务器构建），届时按提示导入对应 tag 即可。

## 4. 环境变量（完整表）

| 变量 | 必需 | 默认 | 说明 |
|---|---|---|---|
| `PUBLIC_URL` | ✅ | — | 对外 origin，须等于反代地址；非 localhost 时**必须 https**。WebAuthn origin/CSRF 都靠它 |
| `DSH_BASE_DOMAIN` | ✅ | — | 主机子域所在区（如 `dsh.example.com`） |
| `SESSION_SECRET` | ✅ | — | 会话 cookie HMAC，≥32 字符 |
| `ADMIN_TOKEN` | ✅ | — | `/v1/admin/*` Bearer，≥16 字符 |
| `DATABASE_URL` | ✅ | — | `postgres://…` 或 `pglite:<dir>` |
| `DNS_PROVIDER` | ✅ | — | `aliyun`/`dnspod`/`fake`，启动即校验，未知值拒绝启动 |
| `PORT` / `HOST` | | 3080 / `0.0.0.0` | 容器内固定 8080 |
| `WEB_DIST` | | `packages/web/dist` | 镜像内 `/app/packages/web/dist` |
| `TRUST_PROXY` | | `0` | **反代后必须 1**，否则限流拿到反代 IP |
| `RP_ID` / `RP_NAME` | | `PUBLIC_URL` 主机名 / `DSH Link` | WebAuthn |
| `DNS_TTL` | | `60` | AAAA/TXT TTL；阿里云/DNSPod 最小 **600**，会自动抬到 600 |
| `ACME_TXT_WAIT_MS` | | `10000` | 写 TXT 后等权威 NS 可见的上限 |
| `PROBER_URL` | | 空 | 空=本机直连探测（需 IPv6）；设置则用独立探测节点 |
| `LOG_LEVEL` | | `info` | fatal…trace/silent |
| `ALIYUN_ACCESS_KEY_ID/SECRET` | | 空 | `DNS_PROVIDER=aliyun` 时必需 |
| `DNSPOD_SECRET_ID/KEY` | | 空 | `DNS_PROVIDER=dnspod` 时必需 |
| `HOST_BIND` / `HOST_PORT` | | `127.0.0.1` / `8080` | 仅 compose 端口发布；若反代在容器内，可改为 Docker 宿主桥接地址。`deploy.sh` 的 healthz 探针会按它解析 |

## 5. 真实域名与 DNS 切换（可选，走 ACME DNS-01 时使用）

前置：一个域名；`dsh.<域名>` 区托管到阿里云 DNS 或 DNSPod；`api.<域名>` A 记录指向
你的服务器公网 IP；80/443 公网可达（HTTP-01 用）。

1. **改 `.env`**：`PUBLIC_URL=https://api.<域名>`、`DSH_BASE_DOMAIN=dsh.<域名>`、
   `TRUST_PROXY=1`、`DNS_PROVIDER=aliyun|dnspod` + 凭据。
2. **加反代站点**：把 `deploy/Caddyfile.example` 的 `api.<域名>` 块加进既有 Caddy 的
   Caddyfile，`reverse_proxy <HOST_BIND>:8080`，再 `caddy reload`；
   **Caddy 在容器里时回环不可达**，必须用宿主桥接地址（如 Docker 网关 IP）。
3. `./scripts/deploy/deploy.sh --host user@your-server --no-build` → `curl -fsS https://api.<域名>/v1/healthz`
   预期 `{"ok":true,...}`，证书由 Caddy 自动签。
4. **子域委托**：主机记录 `<label>.dsh.<域名>`（26 位 base32）；插件在 `dsh.<域名>` 区写
   AAAA 与 `_acme-challenge.<fqdn>` TXT。最省事是把整个 `dsh.<域名>` 区托管在该服务商；
   否则从父域 `NS` 委派：`dsh.<域名> IN NS <服务商 NS>`。

**阿里云最小权限 RAM 策略**（只允许操作该区记录；用户只开编程访问，AK 只写服务器 `.env`）：

```json
{
  "Version": "1",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "alidns:DescribeDomainRecords",
      "alidns:AddDomainRecord",
      "alidns:UpdateDomainRecord",
      "alidns:DeleteDomainRecord"
    ],
    "Resource": "acs:alidns:*:*:domain/dsh.<域名>"
  }]
}
```

**DNSPod**：腾讯云「访问管理 → API 密钥」建 `SecretId`/`SecretKey`，权限收紧到该域名下的
`CreateRecord`/`ModifyRecord`/`DeleteRecord`/`DescribeRecordList`；填
`DNSPOD_SECRET_ID`/`DNSPOD_SECRET_KEY`，`DNS_PROVIDER=dnspod`（TC3-HMAC-SHA256，
`dnspod.tencentcloudapi.com`，版本 `2021-03-23`）。

切换后验证：绑定一台主机后 `GET https://api.<域名>/v1/admin/hosts` 的 `fqdn` 的 AAAA 应与
电脑实际地址一致；`dig +short AAAA <fqdn>`、`dig +short TXT _acme-challenge.<fqdn>` 可查。

## 5.5 主机寻址：IPv6 直连 + 本地私有 CA（2026-12-11 起）

**不再需要 DNS 服务商凭据（AK）。** 主机地址不经 DNS：手机直接用
`https://[<ipv6>]:<port>/` 连接用户电脑；证书由**用户电脑上的本地私有 CA** 签发
（IP SAN），CA 证书经注册服务器下发到手机安装一次。契约见 `docs/CONTRACTS.md` §15。

### 5.5.1 注册站（本服务器）无需任何 DNS 写权限

`api.<域名>` 的 A 记录由你手工维护，证书由 Caddy（或其他 HTTPS 反代）自动申请（HTTP-01）。
因此 `DNS_PROVIDER=none`，服务器**不发起任何 DNS API 调用**。

### 5.5.2 手机端安装根证书（每台手机一次）

1. 在手机上登录注册站 → 主机详情页 → 点「安装根证书」（下载
   `https://api.<域名>/v1/hosts/<hostId>/ca.pem`）。
2. **iOS / iPadOS**：下载后到 设置 → 通用 → VPN与设备管理 安装描述文件，然后
   **必须**再到 设置 → 通用 → 关于本机 → 证书信任设置 → 对 `DSH Link Local CA`
   开启「完全信任」（Apple 官方说明：手动安装的证书默认**不**受 SSL 信任）。
3. **Android**：设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书，用途选
   「VPN 和应用」（选「仅 WLAN」时浏览器可能不认）。
4. 完成后访问 `https://[<ipv6>]:<port>/` 应无证书警告，且可「添加到主屏幕」。

> CA 私钥只存在于用户电脑的 `$DSH_HOME/dsh-link/ca-key.pem`（0600），**从不离开本机**，
> 也不上传服务器；服务器只存 CA 的**公开**证书用于下发。叶子证书 90 天，地址变化时
> 本机自动重签（无网络请求）。

### 5.5.3 已知限制（必须向用户说明）

- IPv6 地址变化后：叶子证书自动重签，但 DSH 的登录 cookie 与 authority 绑定
  （`dsh-remote-<sha256(authority)>`），所以手机需要**重新配对**（电脑上点一次「允许」）。
  这是 DSH 方案 II 的固有限制。
- 用户在手机安装一个根 CA 是一次较宽的信任授予；若不可接受，改用 `certMode: acme` +
  真实 DNS 凭据（回到需要 AK 的路径）。
- 部分中国大陆网络对某些 IPv6 目标做路径过滤（实测 Cloudflare/Google 的 443 超时，
  ICMPv6 与 80 端口正常），主机的 IPv6 若落在被拦前缀，手机可能连不上。

## 6. PSL 与 Let's Encrypt 50 张/周（重要）

- Let's Encrypt 对**每个注册域（eTLD+1）每 7 天**限 **50 张**证书（另有重复证书 5 张/周、
  验证失败 5 次/小时/账户/主机名）。`dsh.<域名>` 不在 PSL 时注册域就是 `<域名>`，**所有用户
  共用额度**，很快撞限。
- 选项（**待用户决定**）：① 把 `dsh.<域名>` 提交 publicsuffix.org（审核数周起）；② 用一张
  `*.dsh.<域名>` 泛域名证书分发到各主机——额度 1 张，但**私钥在用户间共享**，放弃主机间隔离，
  仅适合自用；③ 自建 ACME/商业 CA，成本与信任链另算。
## 7. 备份与恢复

```bash
# 备份（gzip；空库约 20 KB）
ssh -o BatchMode=yes user@your-server \
  "cd /opt/dsh-link && docker compose -f deploy/docker-compose.yml exec -T db \
   pg_dump -U dsh -d dsh --no-owner | gzip > /root/dsh-$(date +%F-%H%M).sql.gz"

# 恢复（先停 server 避免写入；psql 会回显 CREATE TABLE / COPY N）
cd /opt/dsh-link
docker compose -f deploy/docker-compose.yml stop server
gunzip -c /root/dsh-2026-01-01-0300.sql.gz | \
  docker compose -f deploy/docker-compose.yml exec -T db psql -U dsh -d dsh
docker compose -f deploy/docker-compose.yml start server
```

## 8. 日志与审计查询

```bash
docker compose -f deploy/docker-compose.yml logs -f --tail=50 server   # json-file 10MB×3
docker compose -f deploy/docker-compose.yml logs --since=1h db | grep -i error

# 最近 20 条审计
docker compose -f deploy/docker-compose.yml exec -T db psql -U dsh -d dsh -c \
  "SELECT created_at, actor_kind, action, host_id, source_ip
     FROM audit_log ORDER BY created_at DESC LIMIT 20;"
# 主机在线状态（online = last_seen_at 5 分钟内）
docker compose -f deploy/docker-compose.yml exec -T db psql -U dsh -d dsh -c \
  "SELECT fqdn, host(ipv6) AS ipv6, port, last_seen_at,
          (last_seen_at > now() - interval '5 minutes') AS online
     FROM hosts WHERE deleted_at IS NULL ORDER BY last_seen_at DESC NULLS LAST;"
```

## 9. 冒烟（`scripts/deploy/smoke.sh`）

```bash
./scripts/deploy/smoke.sh                                # 默认 http://127.0.0.1:8080
./scripts/deploy/smoke.sh --base https://api.example.com # 指定公网入口
./scripts/deploy/smoke.sh --ssh user@your-server         # 在服务器跑同一套检查，ADMIN_TOKEN 由 .env 注入、不出服务器
```

> 若服务绑定在自定义 `HOST_BIND`（如容器桥接地址），请在远端或本地通过 `--base` 显式指定监听地址。

覆盖：healthz 200+`ok:true`；`/`→302 `/app/`；`/app/` 200 且 CSP
`default-src 'self'; script-src 'self'`（无 `unsafe-inline`）、`X-Frame-Options: DENY`、
`Referrer-Policy: no-referrer`；首屏资源与 `manifest.webmanifest` 200；未登录 `/v1/hosts`
401、管理端无/错令牌 401、未知路由 404；有 `ADMIN_TOKEN` 时创建邀请码（26 位 base32）并在
列表回读（验证 PG 迁移生效）。结尾必须 `SMOKE OK`。

## 10. 升级 DSH 版本检查清单

1. 锁版本：`engines.node >= 24.21`、`packages/dsh-link` 的 `engines.dsh = 0.2.3-alpha.4`、
   `acme-client 5.4.0`；镜像内 Node/pnpm 由 `deploy/Dockerfile` 的 ARG 固定。
2. `pnpm -w test && pnpm -w typecheck && pnpm -w lint`（退出码 0）。
3. `./scripts/e2e/run-e2e.sh`（T8 基线 116/116 PASS）——DSH 升级最易打破配置三行与监听迁移。
4. 重建产物：shared → web → **`node packages/server/scripts/build-dist.mjs`**（漏了就没有
   `.sql` 迁移，healthz 仍 200 但所有 DB 路由 500）。
5. `./scripts/deploy/deploy.sh` → smoke → 观察 10 分钟日志。
6. 回滚：`./scripts/deploy/deploy.sh --rollback`（`previous` 镜像）。
7. 插件与服务器走契约 §2；升级前确认插件端 schema 未变，一轮 e2e 是唯一可靠证据。

## 11. ICP 备案提示

服务器在大陆（阿里云华东），**域名解析到该 IP 并提供 HTTP(S) 需要 ICP 备案**，未备案 80/443
会被阻断；`api.<域名>` 与 `dsh.<域名>` 都要在备案主体下。暂不备案就只能走 IP，而 WebAuthn
需要 HTTPS+域名，实际不可用。**待用户确认备案状态。**

## 12. 已知限制（同 ARCHITECTURE §6）

- **绑定 ≠ 准入**：DSH 官方远程连接没有按设备的权限/撤销列表，任何拿到官方二维码的人都能
  登录（cookie 有效 30 天）；本服务只记录与管理绑定关系。
- **单设备解绑不生效**：解绑只删服务端记录；踢掉已登录设备只能「撤销全部设备登录」并让所有
  手机重新扫码；官方二维码 120 秒内任何持有者都可抢先兑换。
- 主机休眠/离线无法连接，不做唤醒；无全局 IPv6 时绑定降级为 `no_ipv6`；证书私钥只在用户
  电脑上，本服务器不接触会话与私钥。
