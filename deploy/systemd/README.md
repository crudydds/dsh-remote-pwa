# 裸机部署（不使用 Docker）

目标服务器只有 1.6 GB 内存，容器隔离 + 资源上限更安全，因此 **默认路径是
`deploy/docker-compose.yml`**。本目录只是当 Docker 不可用时的备选方案，步骤写全，
但本轮没有在服务器上验证过（文档中会明确标注）。

## 1. 一次性准备

```bash
# Node 24（>= 24.21）；用发行版包管理器或 nodesource
node -v                                  # 预期 v24.21.x

# PostgreSQL 16 本机实例
sudo apt-get install -y postgresql-16
sudo -u postgres createuser dsh --pwprompt
sudo -u postgres createdb -O dsh dsh

# 代码与产物
sudo useradd --system --home /opt/dsh-link --shell /usr/sbin/nologin dsh-link
sudo git clone <repo> /opt/dsh-link       # 或 rsync 同步
cd /opt/dsh-link
corepack enable && pnpm install --frozen-lockfile
pnpm --filter @dsh-link/shared build
pnpm --filter @dsh-link/web build
node packages/server/scripts/build-dist.mjs   # 必须：拷贝 .sql 迁移
sudo chown -R dsh-link:dsh-link /opt/dsh-link /var/lib/dsh-link

# 环境文件（chmod 600，root 属主）
sudo install -d -m 0750 /etc/dsh-link
sudo install -m 0600 deploy/systemd/dsh-link.env.example /etc/dsh-link/env
sudo editor /etc/dsh-link/env
```

## 2. 安装并启动

```bash
sudo install -m 0644 deploy/systemd/dsh-link.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dsh-link
systemctl status dsh-link --no-pager          # 预期 active (running)
curl -fsS http://127.0.0.1:8080/v1/healthz    # 预期 {"ok":true,"version":"0.1.0"}
```

## 3. 反向代理

与容器部署共用一份 `deploy/Caddyfile.example`：把 `api.<域名>` 指向
`127.0.0.1:8080` 即可（裸机时反代和 server 在同一命名空间）。
`TRUST_PROXY=1` 必须同时设置。

## 4. 升级与回滚

```bash
cd /opt/dsh-link && git pull --ff-only
pnpm install --frozen-lockfile
pnpm --filter @dsh-link/shared build && pnpm --filter @dsh-link/web build
node packages/server/scripts/build-dist.mjs
sudo systemctl restart dsh-link
curl -fsS http://127.0.0.1:8080/v1/healthz
```

回滚：`git checkout <上一个 tag>`，重跑上面的 build 三步，再 restart。
（无 Docker 时没有镜像层可回退，所以升级前先 `git tag` 或记下 commit。）

## 5. 与 Docker 方案的差异

| 项 | Docker | 裸机 |
|---|---|---|
| 内存上限 | `mem_limit` 512m/256m（已生效） | systemd `MemoryMax=512M` |
| 数据库 | 容器内 Postgres + 命名卷 | 宿主 PostgreSQL 16 |
| 备份 | `docker compose exec db pg_dump` | `pg_dump -U dsh dsh` |
| 升级 | 重建镜像，可回退旧 tag | git checkout + 重建 |
| 隔离 | 非 root + cap_drop ALL | `ProtectSystem=strict` 等 |

结论：服务器资源允许时优先 Docker；本目录用于「Docker 被禁用/无权限」的兜底。
