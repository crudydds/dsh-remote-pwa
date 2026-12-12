#!/usr/bin/env bash
#
# 部署后冒烟（docs/TASKS.md T9）。只读 + 一条邀请码写入，可反复执行。
#
#   cp deploy/deploy.env.example deploy/deploy.env           # 可选：写入自己的默认目标
#   ./scripts/deploy/smoke.sh                                # 读取 SMOKE_BASE_URL/PUBLIC_URL，默认 http://127.0.0.1:8080
#   ./scripts/deploy/smoke.sh --base https://api.example.com # 指定公网入口
#   ./scripts/deploy/smoke.sh --ssh user@your-server         # 在服务器上跑同一套检查（.env 注入 ADMIN_TOKEN）
#
# 远程模式通过 ssh（BatchMode）在服务器上执行本脚本，并从 deploy/.env 读取
# ADMIN_TOKEN；令牌不会出现在本机命令行里（只出现在服务器进程环境）。
# 没有 ADMIN_TOKEN 时跳过管理端写入检查（标记 SKIP，不算失败）。

set -uo pipefail

# 若在仓库内执行且存在 deploy/deploy.env，按“参数 > 环境变量 > deploy.env > 默认值”加载配置。
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  _SMOKE_REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
  if [ -f "$_SMOKE_REPO_ROOT/deploy/deploy.env" ]; then
    while IFS= read -r _line || [ -n "$_line" ]; do
      _line="${_line%$'\r'}"
      case "$_line" in ''|'#'*) continue ;; esac
      case "$_line" in *=*) ;; *) continue ;; esac
      _k="${_line%%=*}"; _v="${_line#*=}"
      _k="${_k#"${_k%%[![:space:]]*}"}"; _k="${_k%"${_k##*[![:space:]]}"}"
      _v="${_v#"${_v%%[![:space:]]*}"}"; _v="${_v%"${_v##*[![:space:]]}"}"
      _v="${_v#\"}"; _v="${_v%\"}"; _v="${_v#\'}"; _v="${_v%\'}"
      case "$_k" in
        DSH_DEPLOY_DIR|PUBLIC_URL|SMOKE_BASE_URL)
          if [ -z "${!_k+x}" ]; then printf -v "$_k" '%s' "$_v"; fi
          ;;
      esac
    done < "$_SMOKE_REPO_ROOT/deploy/deploy.env"
  fi
fi

# 默认优先取 BASE_URL → SMOKE_BASE_URL → PUBLIC_URL → http://127.0.0.1:8080。
BASE_URL="${BASE_URL:-${SMOKE_BASE_URL:-${PUBLIC_URL:-http://127.0.0.1:8080}}}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"
DSH_DEPLOY_DIR="${DSH_DEPLOY_DIR:-/opt/dsh-link}"
SSH_TARGET=""

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ssh) SSH_TARGET="${2:?--ssh 需要一个 ssh 目标}"; shift 2 ;;
    --ssh=*) SSH_TARGET="${1#*=}"; shift ;;
    --base) BASE_URL="${2:?--base 需要一个 URL}"; shift 2 ;;
    --base=*) BASE_URL="${1#*=}"; shift ;;
    --dir) DSH_DEPLOY_DIR="${2:?--dir 需要一个路径}"; shift 2 ;;
    --dir=*) DSH_DEPLOY_DIR="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "未知参数：$1" >&2; exit 2 ;;
    *) BASE_URL="$1"; shift ;;
  esac
done
BASE_URL="${BASE_URL%/}"

# 远程模式：在服务器上重跑本脚本，ADMIN_TOKEN 由远端 .env 注入。
if [ -n "$SSH_TARGET" ]; then
  self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  exec ssh -o BatchMode=yes -o ConnectTimeout=10 "$SSH_TARGET" \
    "cd '$DSH_DEPLOY_DIR' && ADMIN_TOKEN=\"\$(sed -n 's/^ADMIN_TOKEN=//p' deploy/.env 2>/dev/null | head -1)\" BASE_URL='$BASE_URL' bash -s" \
    < "$self"
fi

command -v curl >/dev/null 2>&1 || { echo "smoke: 需要 curl" >&2; exit 2; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/dsh-smoke.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

pass=0 fail=0 skip=0
ok() { pass=$((pass + 1)); printf 'PASS  %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL  %s\n' "$*"; }
skipped() { skip=$((skip + 1)); printf 'SKIP  %s\n' "$*"; }

# request METHOD URL PREFIX [curl args...] → 打印 HTTP 状态码
request() {
  local method=$1 url=$2 prefix=$3
  shift 3
  curl -sS -m 10 -o "$prefix.body" -D "$prefix.headers" -w '%{http_code}' \
    -X "$method" "$url" "$@" 2>"$prefix.err" || true
}

header_of() { # header_of FILE NAME
  grep -i "^$2:" "$1" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r'
}

body_of() { cat "$1" 2>/dev/null || true; }

expect_status() { # expect_status NAME EXPECTED ACTUAL
  if [ "$2" = "$3" ]; then ok "$1（HTTP $3）"; else bad "$1：期望 HTTP $2，实际 $3"; fi
}

expect_grep() { # expect_grep NAME FILE PATTERN
  if grep -qE "$3" "$2" 2>/dev/null; then ok "$1"; else bad "$1（未匹配 $3）"; fi
}

echo "== DSH Link 冒烟：$BASE_URL"

# 01 healthz
code=$(request GET "$BASE_URL/v1/healthz" "$TMP/health")
expect_status "01 GET /v1/healthz" 200 "$code"
expect_grep "02 healthz ok:true" "$TMP/health.body" '"ok":true'
expect_grep "03 healthz 带 version" "$TMP/health.body" '"version":"[^"]+"'
[ "$(header_of "$TMP/health.headers" x-content-type-options)" = "nosniff" ] \
  && ok "04 healthz 安全头 nosniff" || bad "04 healthz 缺少 x-content-type-options: nosniff"

# 05 根路径跳转
code=$(request GET "$BASE_URL/" "$TMP/root")
expect_status "05 GET / 重定向" 302 "$code"
case "$(header_of "$TMP/root.headers" location)" in
  */app/*) ok "06 / → /app/" ;;
  *) bad "06 / 的 Location 不是 /app/（实际：$(header_of "$TMP/root.headers" location)）" ;;
esac

# 07 页面与 CSP
code=$(request GET "$BASE_URL/app/" "$TMP/app")
expect_status "07 GET /app/ 页面" 200 "$code"
expect_grep "08 /app/ 返回 HTML" "$TMP/app.body" '<!doctype html|<html'
csp=$(header_of "$TMP/app.headers" content-security-policy)
case "$csp" in
  *"default-src 'self'"*"script-src 'self'"*) ok "09 CSP default-src/script-src 'self'" ;;
  *) bad "09 CSP 不符：${csp:-<缺失>}" ;;
esac
case "$csp" in
  *"unsafe-inline"*) bad "10 CSP 含 unsafe-inline（禁止）" ;;
  *) ok "10 CSP 无 unsafe-inline" ;;
esac
[ "$(header_of "$TMP/app.headers" x-frame-options)" = "DENY" ] \
  && ok "11 /app/ X-Frame-Options: DENY" || bad "11 /app/ X-Frame-Options 不是 DENY"
[ "$(header_of "$TMP/app.headers" referrer-policy)" = "no-referrer" ] \
  && ok "12 /app/ Referrer-Policy: no-referrer" || bad "12 /app/ Referrer-Policy 不是 no-referrer"

# 13 页面引用的第一个静态资源可取回（证明 /app/* 与 vendor 产物完整）
asset=$(grep -oE '(src|href)="[^"#]+"' "$TMP/app.body" 2>/dev/null | head -1 | sed -E 's/^(src|href)="//; s/"$//')
if [ -n "$asset" ]; then
  case "$asset" in http*) asset_url=$asset ;; /*) asset_url="$BASE_URL$asset" ;; *) asset_url="$BASE_URL/app/$asset" ;; esac
  code=$(request GET "$asset_url" "$TMP/asset")
  expect_status "13 静态资源 $asset" 200 "$code"
else
  bad "13 /app/ 页面里找不到静态资源引用"
fi
code=$(request GET "$BASE_URL/app/manifest.webmanifest" "$TMP/manifest")
expect_status "14 PWA manifest" 200 "$code"

# 15-18 鉴权边界
code=$(request GET "$BASE_URL/v1/devices/me" "$TMP/unauth")
expect_status "15 未登录 GET /v1/devices/me 被拒" 401 "$code"
expect_grep "16 错误体 code=unauthorized" "$TMP/unauth.body" '"code":"unauthorized"'
code=$(request GET "$BASE_URL/v1/admin/hosts" "$TMP/noadmin")
expect_status "17 无令牌访问管理端被拒" 401 "$code"
code=$(request GET "$BASE_URL/v1/admin/hosts" "$TMP/badtoken" -H 'authorization: Bearer smoke-wrong-token-00000000')
expect_status "18 错误 ADMIN_TOKEN 被拒" 401 "$code"

# 19 未知路由
code=$(request GET "$BASE_URL/v1/definitely-not-a-route" "$TMP/notfound")
expect_status "19 未知路由 404" 404 "$code"
expect_grep "20 404 错误体 code=not_found" "$TMP/notfound.body" '"code":"not_found"'

# 21-23 管理端写入 + 数据库往返（证明 PG 迁移已应用）
if [ -z "$ADMIN_TOKEN" ]; then
  skipped "21-23 管理端邀请码（未提供 ADMIN_TOKEN）"
else
  code=$(request POST "$BASE_URL/v1/admin/invites" "$TMP/invite" \
    -H "authorization: Bearer $ADMIN_TOKEN" \
    -H 'content-type: application/json' --data '{"label":"deploy-smoke"}')
  expect_status "21 POST /v1/admin/invites" 200 "$code"
  expect_grep "22 邀请码为 26 位 base32（5-5-5-5-6）" "$TMP/invite.body" \
    '"inviteCode":"[2-9A-HJ-NOP-TV-Z]{5}(-[2-9A-HJ-NOP-TV-Z]{5}){3}-[2-9A-HJ-NOP-TV-Z]{6}"'
  invite_id=$(grep -oE '"inviteId":"[^"]+"' "$TMP/invite.body" 2>/dev/null | head -1 | cut -d: -f2 | tr -d '"')
  code=$(request GET "$BASE_URL/v1/admin/invites" "$TMP/invites" \
    -H "authorization: Bearer $ADMIN_TOKEN")
  expect_status "23 GET /v1/admin/invites（数据库往返）" 200 "$code"
  if [ -n "$invite_id" ] && grep -qF "$invite_id" "$TMP/invites.body"; then
    ok "24 刚创建的邀请码出现在列表里"
  else
    bad "24 列表里找不到刚创建的邀请码 $invite_id"
  fi
fi

echo "------------------------------------------------------------"
printf 'SMOKE RESULT: %d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ] || exit 1
echo "SMOKE OK"
