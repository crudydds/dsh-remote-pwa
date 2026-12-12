#!/usr/bin/env bash
#
# DSH Link 一键部署（docs/TASKS.md T9）。
#
# 流程：rsync 同步仓库 → 首次生成 deploy/.env（随机密钥）→ compose config 校验
#       → docker compose up -d --build → /v1/healthz 轮询 → 容器/内存/权限自检
#       → smoke.sh 冒烟。失败时打印回滚命令（或加 --rollback 自动回滚）。
#
# 常用：
#   cp deploy/deploy.env.example deploy/deploy.env  # 填入自己的服务器与域名（不入库）
#   ./scripts/deploy/deploy.sh --no-build           # 自动读取 deploy/deploy.env
#   ./scripts/deploy/deploy.sh --host user@your-server --no-build --no-smoke
#   ./scripts/deploy/deploy.sh --rollback           # 回到上一个镜像
#   ./scripts/deploy/deploy.sh --local              # 在本机跑同一套 compose（验证用）
#
# ⚠ 低内存主机（如 1–2 GB RAM）**不要**直接跑默认的服务器端构建：
#   在服务器上 pnpm+tsc 构建容易把内存打满导致 SSH 失联。
#   正确顺序：本机 `docker buildx build --platform linux/amd64 ... --load`
#   → `docker save | ssh user@your-server 'docker load && docker tag ...'` → 再跑 `--no-build`。
#
# 修改部署配置（服务器、域名、绑定地址等）：编辑本地 `deploy/deploy.env` 或通过参数/环境变量传入。

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)

# 可选读取本地部署配置 deploy/deploy.env（仅补缺，不覆盖已显式设置的环境变量）。
load_local_deploy_env() {
  local env_file="$REPO_ROOT/deploy/deploy.env"
  [ -f "$env_file" ] || return 0
  local line key val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    case "$line" in *=*) ;; *) continue ;; esac
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    val="${val#\"}" ; val="${val%\"}"
    val="${val#\'}" ; val="${val%\'}"
    case "$key" in
      DSH_DEPLOY_HOST|DSH_DEPLOY_DIR|DSH_DEPLOY_PORT|HOST_BIND|HOST_PORT|PUBLIC_URL|DSH_BASE_DOMAIN|DNS_PROVIDER|TRUST_PROXY|SMOKE_BASE_URL)
        if [ -z "${!key+x}" ]; then
          printf -v "$key" '%s' "$val"
        fi
        ;;
    esac
  done < "$env_file"
}
load_local_deploy_env

SSH_TARGET="${DSH_DEPLOY_HOST:-}"
REMOTE_DIR="${DSH_DEPLOY_DIR:-/opt/dsh-link}"
HOST_PORT="${DSH_DEPLOY_PORT:-${HOST_PORT:-8080}}"
HOST_PORT_EXPLICIT=0
if [ -n "${DSH_DEPLOY_PORT:-}" ]; then HOST_PORT_EXPLICIT=1; fi
HOST_BIND="${HOST_BIND:-127.0.0.1}"
PUBLIC_URL="${PUBLIC_URL:-http://127.0.0.1:${HOST_PORT}}"
DNS_PROVIDER="${DNS_PROVIDER:-none}"
TRUST_PROXY="${TRUST_PROXY:-0}"
# 远端实际监听地址（由服务器 deploy/.env 的 HOST_BIND/HOST_PORT 解析，见 resolve_remote_endpoint）
REMOTE_BIND=""
REMOTE_PORT=""
PROBE_BASE=""
HEALTH_URL=""
BASE_DOMAIN="${DSH_BASE_DOMAIN:-dsh.example.com}"
DO_BUILD=1
DO_SYNC=1
DO_SMOKE=1
LOCAL=0
ROLLBACK=0

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --host) SSH_TARGET="${2:?}"; shift 2 ;;
    --dir) REMOTE_DIR="${2:?}"; shift 2 ;;
    --port) HOST_PORT="${2:?}"; HOST_PORT_EXPLICIT=1; shift 2 ;;
    --public-url) PUBLIC_URL="${2:?}"; shift 2 ;;
    --base-domain) BASE_DOMAIN="${2:?}"; shift 2 ;;
    --no-build) DO_BUILD=0; shift ;;
    --no-sync) DO_SYNC=0; shift ;;
    --no-smoke) DO_SMOKE=0; shift ;;
    --local) LOCAL=1; shift ;;
    --rollback) ROLLBACK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数：$1" >&2; usage >&2; exit 2 ;;
  esac
done

COMPOSE_FILE="deploy/docker-compose.yml"
IMAGE_NAME="dsh-link-server:local"
PREV_IMAGE="dsh-link-server:previous"

say() { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die() { printf '\n部署失败：%s\n' "$*" >&2; exit 1; }

rssh() { ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "$@"; }

# 服务器 deploy/.env 里某个键的值（只做字面解析，不 source）；读不到返回空。
remote_env_value() {
  rssh "sed -n 's/^$1=//p' '$REMOTE_DIR/deploy/.env' 2>/dev/null | tail -1" 2>/dev/null \
    | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"//' -e 's/"$//' || true
}

# 探测用的主机：0.0.0.0/::/空无法直连（回落 127.0.0.1）；IPv6 字面量补方括号。
probe_host() {
  case "$1" in
    ''|0.0.0.0|'::'|'::1'|'[::]'|'[::1]') printf '127.0.0.1' ;;
    *:*) printf '[%s]' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

# 解析远端监听地址：服务可能绑在自定义 HOST_BIND（例如供容器内反代访问的宿主桥接地址），
# 硬编码 127.0.0.1 可能会 Connection refused。
# 优先级：--port/DSH_DEPLOY_PORT > 服务器 .env > 默认 127.0.0.1:8080。
resolve_remote_endpoint() {
  local bind port
  bind=$(remote_env_value HOST_BIND)
  bind=${bind:-127.0.0.1}
  port=$(remote_env_value HOST_PORT)
  port=${port:-8080}
  if [ "$HOST_PORT_EXPLICIT" = 1 ]; then
    port=$HOST_PORT
  fi
  REMOTE_BIND=$bind
  REMOTE_PORT=$port
  PROBE_BASE="http://$(probe_host "$bind"):$port"
  HEALTH_URL="$PROBE_BASE/v1/healthz"
}

rollback_hint() {
  local url=${HEALTH_URL:-http://127.0.0.1:$HOST_PORT/v1/healthz}
  cat <<EOF

回滚到上一个镜像：
  ssh ${SSH_OPTS[*]} $SSH_TARGET 'cd $REMOTE_DIR && docker tag $PREV_IMAGE $IMAGE_NAME \\
    && docker compose -f $COMPOSE_FILE up -d --no-build && sleep 5 \\
    && curl -fsS $url'
或直接：
  $0 --rollback

查看日志：
  ssh ${SSH_OPTS[*]} $SSH_TARGET 'cd $REMOTE_DIR && docker compose -f $COMPOSE_FILE logs --tail=100 server'
EOF
}

# --------------------------------------------------------------- 环境文件 ---

write_env() { # write_env DEST  (内容从 stdin 读，权限 600)
  local dest=$1
  umask 077
  cat > "$dest"
  chmod 600 "$dest"
}

generate_env() { # generate_env > envfile
  local session admin pg
  session=$(openssl rand -hex 32)
  admin=$(openssl rand -hex 32)
  pg=$(openssl rand -hex 24)
  cat <<EOF
# 由 scripts/deploy/deploy.sh 生成（$(date -u +%Y-%m-%dT%H:%M:%SZ)）。
# 含密钥：chmod 600，勿提交仓库，勿贴进聊天。真实域名/DNS 凭据待用户提供。
PUBLIC_URL=$PUBLIC_URL
DSH_BASE_DOMAIN=$BASE_DOMAIN
SESSION_SECRET=$session
ADMIN_TOKEN=$admin
DATABASE_URL=postgres://dsh:$pg@db:5432/dsh
POSTGRES_USER=dsh
POSTGRES_PASSWORD=$pg
POSTGRES_DB=dsh
DNS_PROVIDER=$DNS_PROVIDER
PORT=8080
HOST=0.0.0.0
WEB_DIST=/app/packages/web/dist
TRUST_PROXY=$TRUST_PROXY
RP_NAME=DSH Link
DNS_TTL=60
ACME_TXT_WAIT_MS=10000
LOG_LEVEL=info
HOST_BIND=$HOST_BIND
HOST_PORT=$HOST_PORT
DSH_IMAGE_TAG=local
EOF
}

# ---------------------------------------------------------------- 远程部署 ---

deploy_remote() {
  [ -n "$SSH_TARGET" ] || die "请通过 --host user@your-server 或环境变量 DSH_DEPLOY_HOST 指定目标服务器"
  say "0/7 预检：SSH（BatchMode）与远端工具链"
  rssh 'true' >/dev/null || die "无法通过 SSH 登录 ${SSH_TARGET}（BatchMode）"
  rssh 'command -v docker >/dev/null && docker compose version >/dev/null' \
    || die "远端缺少 docker / docker compose 插件"
  info "${SSH_TARGET}：$(rssh 'docker --version') / $(rssh 'docker compose version --short 2>/dev/null || true')"

  say "1/7 同步仓库 → ${REMOTE_DIR}（rsync，排除 node_modules/.git/dist/密钥）"
  if [ "$DO_SYNC" = 1 ]; then
    rssh "mkdir -p '$REMOTE_DIR'"
    RSYNC_SSH="ssh ${SSH_OPTS[*]}"
    if ! rsync -az --delete --stats \
        -e "$RSYNC_SSH" \
        --exclude '.git/' --exclude 'node_modules/' --exclude '.pnpm-store/' \
        --exclude 'packages/*/dist/' --exclude 'coverage/' --exclude '.vitest-*' \
        --exclude '*.log' --exclude '*.pem' --exclude '*.key' --exclude '.DS_Store' \
        --exclude 'deploy/.env' --exclude 'deploy/deploy.env' \
        "$REPO_ROOT/" "$SSH_TARGET:$REMOTE_DIR/" 2>&1 | tail -12; then
      die "rsync 失败（远端是否安装 rsync？）"
    fi
  else
    info "跳过同步（--no-sync）"
  fi

  say "2/7 环境文件 deploy/.env（仅首次生成，权限 600）"
  if rssh "test -f '$REMOTE_DIR/deploy/.env'"; then
    rssh "cd '$REMOTE_DIR' && grep -q '^SESSION_SECRET=.\{32,\}' deploy/.env && grep -q '^ADMIN_TOKEN=.\{16,\}' deploy/.env" \
      || die "远端 deploy/.env 缺少 SESSION_SECRET(>=32)/ADMIN_TOKEN(>=16)"
    info "复用已有 $SSH_TARGET:$REMOTE_DIR/deploy/.env（未覆盖）"
  else
    generate_env | rssh "mkdir -p '$REMOTE_DIR/deploy' && umask 077 && cat > '$REMOTE_DIR/deploy/.env' && chmod 600 '$REMOTE_DIR/deploy/.env'"
    info "已生成 $SSH_TARGET:$REMOTE_DIR/deploy/.env（600）—— 请立即保存该文件位置，脚本不会打印内容"
  fi
  info "权限自检：$(rssh "stat -c '%a %U:%G %n' '$REMOTE_DIR/deploy/.env'")"
  resolve_remote_endpoint
  info "远端监听：${REMOTE_BIND}:${REMOTE_PORT}（探测 ${HEALTH_URL}）"

  say "3/7 docker compose config 校验"
  rssh "cd '$REMOTE_DIR' && HOST_BIND='$REMOTE_BIND' HOST_PORT='$REMOTE_PORT' docker compose -f $COMPOSE_FILE config -q" \
    || die "compose 配置校验不通过"
  info "config OK"

  say "4/7 构建并启动（保留旧镜像为 $PREV_IMAGE 以便回滚）"
  rssh "cd '$REMOTE_DIR' && (docker image inspect $IMAGE_NAME >/dev/null 2>&1 && docker tag $IMAGE_NAME $PREV_IMAGE || true)"
  if [ "$DO_BUILD" = 1 ]; then
    rssh "cd '$REMOTE_DIR' && HOST_BIND='$REMOTE_BIND' HOST_PORT='$REMOTE_PORT' docker compose -f $COMPOSE_FILE up -d --build" \
      || { rollback_hint; die "docker compose up --build 失败"; }
  else
    # 护栏（2026-12-11 事故）：1.6 GB 主机上构建会把 sshd 挤出内存，整机失联。
    # compose 遇到缺失镜像会**静默回退到服务器端构建**，所以这里先查镜像再显式 --no-build。
    if ! rssh "docker image inspect $IMAGE_NAME >/dev/null 2>&1"; then
      die "远端缺少 $IMAGE_NAME 镜像——不要在服务器上构建。先在本机构建并导入：
  docker buildx build --platform linux/amd64 -f deploy/Dockerfile -t dsh-link-server:amd64 --load .
  docker save dsh-link-server:amd64 | ssh $SSH_TARGET 'docker load && docker tag dsh-link-server:amd64 $IMAGE_NAME'"
    fi
    rssh "cd '$REMOTE_DIR' && HOST_BIND='$REMOTE_BIND' HOST_PORT='$REMOTE_PORT' docker compose -f $COMPOSE_FILE up -d --no-build" \
      || { rollback_hint; die "docker compose up 失败"; }
  fi

  say "5/7 健康检查（${HEALTH_URL}，最多 120s）"
  if rssh "for i in \$(seq 1 60); do curl -fsS -m 2 '${HEALTH_URL}' && echo && exit 0; sleep 2; done; exit 1"; then
    info "healthz OK（${HEALTH_URL}）"
  else
    rssh "cd '$REMOTE_DIR' && docker compose -f $COMPOSE_FILE ps" || true
    rssh "cd '$REMOTE_DIR' && docker compose -f $COMPOSE_FILE logs --tail=40 server" || true
    rollback_hint
    die "healthz 未在 120s 内就绪（${HEALTH_URL}）"
  fi

  say "6/7 运行态自检（非 root、内存上限、db 健康）"
  info "compose ps："
  rssh "cd '$REMOTE_DIR' && docker compose -f $COMPOSE_FILE ps --format '{{.Name}}  {{.State}}  {{.Status}}'" | sed 's/^/   /'
  local uid
  uid=$(rssh "cd '$REMOTE_DIR' && docker compose -f $COMPOSE_FILE exec -T server id -u" | tr -d '\r')
  [ "$uid" = "1000" ] || die "server 容器不是以 node(uid 1000) 运行（实际 ${uid}）"
  info "server 容器用户 uid=${uid}（非 root）"
  info "内存上限（docker stats LIMIT 列）："
  rssh "docker stats --no-stream --format '{{.Name}}  {{.MemUsage}}  ({{.MemPerc}})' | grep -E 'dsh-link-(server|db)'" | sed 's/^/   /'
  rssh "cd '$REMOTE_DIR' && docker compose -f $COMPOSE_FILE exec -T db pg_isready -U dsh -d dsh" >/dev/null \
    && info "db pg_isready OK"

  say "7/7 冒烟（scripts/deploy/smoke.sh）"
  if [ "$DO_SMOKE" = 1 ]; then
    bash "$REPO_ROOT/scripts/deploy/smoke.sh" --ssh "$SSH_TARGET" --dir "$REMOTE_DIR" --base "$PROBE_BASE" \
      || die "冒烟未通过"
  else
    info "跳过冒烟（--no-smoke）"
  fi
}

# ---------------------------------------------------------------- 本地模式 ---

deploy_local() {
  cd "$REPO_ROOT"
  say "本地模式：deploy/.env + docker compose（用于验证工件，不是生产部署）"
  if [ ! -f deploy/.env ]; then
    generate_env | write_env deploy/.env
    info "已生成 deploy/.env（600）"
  else
    info "复用 deploy/.env"
  fi
  say "compose config"
  HOST_PORT="$HOST_PORT" docker compose -f "$COMPOSE_FILE" config -q || die "compose 配置校验不通过"
  say "构建并启动"
  HOST_PORT="$HOST_PORT" docker compose -f "$COMPOSE_FILE" up -d --build || die "compose up 失败"
  say "健康检查"
  local i
  for i in $(seq 1 60); do
    if curl -fsS -m 2 "http://127.0.0.1:$HOST_PORT/v1/healthz" >/dev/null 2>&1; then
      info "healthz OK"; break
    fi
    [ "$i" = 60 ] && die "healthz 未就绪"
    sleep 2
  done
  if [ "$DO_SMOKE" = 1 ]; then
    ADMIN_TOKEN=$(sed -n 's/^ADMIN_TOKEN=//p' deploy/.env | head -1) \
      bash scripts/deploy/smoke.sh --base "http://127.0.0.1:$HOST_PORT" || die "冒烟未通过"
  fi
  info "停止：docker compose -f $COMPOSE_FILE down（数据卷保留）"
}

do_rollback() {
  say "回滚：$PREV_IMAGE → $IMAGE_NAME"
  if [ "$LOCAL" = 1 ]; then
    cd "$REPO_ROOT"
    docker image inspect "$PREV_IMAGE" >/dev/null 2>&1 || die "本机没有 $PREV_IMAGE"
    docker tag "$PREV_IMAGE" "$IMAGE_NAME"
    HOST_PORT="$HOST_PORT" docker compose -f "$COMPOSE_FILE" up -d --no-build
    curl -fsS "http://127.0.0.1:$HOST_PORT/v1/healthz" && echo
    return
  fi
  [ -n "$SSH_TARGET" ] || die "请通过 --host user@your-server 或环境变量 DSH_DEPLOY_HOST 指定目标服务器"
  resolve_remote_endpoint
  rssh "docker image inspect $PREV_IMAGE >/dev/null 2>&1" || die "远端没有 $PREV_IMAGE 镜像"
  rssh "cd '$REMOTE_DIR' && docker tag $PREV_IMAGE $IMAGE_NAME && HOST_BIND='$REMOTE_BIND' HOST_PORT='$REMOTE_PORT' docker compose -f $COMPOSE_FILE up -d --no-build"
  rssh "for i in \$(seq 1 30); do curl -fsS -m 2 '${HEALTH_URL}' && echo && exit 0; sleep 2; done; exit 1" \
    || die "回滚后 healthz 仍不健康（${HEALTH_URL}）"
}

if [ "$ROLLBACK" = 1 ]; then
  do_rollback
  exit 0
fi

if [ "$LOCAL" = 1 ]; then deploy_local; else deploy_remote; fi

say "完成"
cat <<EOF
   健康检查：${HEALTH_URL:-http://127.0.0.1:$HOST_PORT/v1/healthz}（监听 ${REMOTE_BIND:-$HOST_BIND}:${REMOTE_PORT:-$HOST_PORT}）
   停止（保留数据卷）：ssh ${SSH_OPTS[*]} $SSH_TARGET 'cd $REMOTE_DIR && docker compose -f $COMPOSE_FILE down'
   停止并删数据（不可恢复）：同上，最后加 -v
   真实域名切换：见 docs/DEPLOY.md「真实域名与 DNS 切换」（待用户提供域名与 DNS 凭据）
EOF
