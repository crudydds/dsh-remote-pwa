#!/usr/bin/env bash
# T7 wiring rig: mount dsh-link into a throwaway DSH_HOME, let it rewrite the three
# listener rows, and assert the whole wiring end to end.
#
#   build (shared + plugin) -> temp DSH_HOME -> profile patch with a literal webserver
#   row -> ready state directory with a certificate pair -> start dsh on [::1]:39080
#   -> dsh-link moves the listener to [::1]:39082 -> assert routes, boot graph, bundle.
#
# Never touches the real ~/.dsh or the desktop DSH. Exit code 0 means every check ran.
# Env: DSH_RIG (default /tmp/dsh-rig).
set -euo pipefail
cd "$(dirname "$0")"

RIG=${DSH_RIG:-/tmp/dsh-rig}
PORT=39080
T7_PORT=39082
LOGS=$RIG/logs/t7
DSH_HOME_DIR=$RIG/home
PROFILE=$DSH_HOME_DIR/profiles/web
PATCH=$PROFILE/cordis.patch.yml
OVERLAY=$RIG/t7-overlay.yml
CERTS=$RIG/t7-certs
STATE=$DSH_HOME_DIR/dsh-link
FQDN=t7.dsh-link.test
REPO=$(cd ../.. && pwd)

mkdir -p "$LOGS" "$CERTS"
NODE=$(ls -d "$RIG"/node-v*/bin/node 2>/dev/null | head -1 || true)
NODE=${NODE:-$(command -v node)}
export PATH="$(dirname "$NODE"):$PATH"
DSH_BIN=$RIG/dsh/node_modules/.bin/dsh

pass=0; fail=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail + 1)); fi
}
code() { local out; out=$(curl -sk -6 --max-time 5 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || true); echo "${out:-000}"; }
Dsh_PID=""

cleanup() {
  if [ -n "$Dsh_PID" ] && kill -0 "$Dsh_PID" 2>/dev/null; then
    kill "$Dsh_PID" 2>/dev/null || true
    for _ in $(seq 1 20); do kill -0 "$Dsh_PID" 2>/dev/null || break; sleep 1; done
    kill -9 "$Dsh_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "== 0. build (shared contracts + the plugin's dist entry)"
"$NODE" "$REPO/node_modules/typescript/bin/tsc" -p "$REPO/packages/shared/tsconfig.build.json"
"$NODE" "$REPO/node_modules/typescript/bin/tsc" -p "$REPO/packages/dsh-link/tsconfig.build.json"
check "shared dist entry built" "1" "$([ -f "$REPO/packages/shared/dist/index.js" ] && echo 1 || echo 0)"
check "plugin dist entry built" "1" "$([ -f "$REPO/packages/dsh-link/dist/index.js" ] && echo 1 || echo 0)"
check "client bundle shipped (no build step)" "1" "$([ -f "$REPO/packages/dsh-link/src/client/bundle.js" ] && echo 1 || echo 0)"

echo "== 1. fresh rig home (node/dsh/certs/temp DSH_HOME)"
[ -f "$RIG/dsh.pid" ] && kill "$(cat "$RIG/dsh.pid")" 2>/dev/null || true
chmod -R u+w "$DSH_HOME_DIR" 2>/dev/null || true
rm -rf "$PROFILE" "$OVERLAY" "$STATE" "$CERTS"
"$NODE" setup.mjs > "$LOGS/setup.log" 2>&1 || { tail -20 "$LOGS/setup.log"; exit 1; }
check "rig node >= 24.22" "1" "$("$NODE" -e 'process.exit(Number(process.versions.node.split(".")[0])>=24 && Number(process.versions.node.split(".")[1])>=22 ? 0 : 1)' && echo 1 || echo 0)"
check "rig dsh is 0.3.0-alpha.1" "0.3.0-alpha.1" "$("$DSH_BIN" --version 2>/dev/null | tr -d '[:space:]' || echo missing)"

echo "== 2. certificate, state directory and the two patch layers"
mkdir -p "$CERTS"
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=t7.local' \
  -addext "subjectAltName=IP:::1,IP:127.0.0.1,DNS:$FQDN" \
  -keyout "$CERTS/key.pem" -out "$CERTS/cert.pem" > "$LOGS/openssl.log" 2>&1
mkdir -p "$STATE" && chmod 700 "$STATE"
cp "$CERTS/cert.pem" "$STATE/cert.pem"; cp "$CERTS/key.pem" "$STATE/key.pem"
chmod 600 "$STATE/cert.pem" "$STATE/key.pem"
printf 'rig-host-token\n' > "$STATE/host-token"; chmod 600 "$STATE/host-token"
cat > "$STATE/state.json" <<JSON
{"version":1,"state":"ready","degradation":[],"updatedAt":"2026-01-01T00:00:00.000Z",
 "host":{"hostId":"11111111-1111-4111-8111-111111111111","subdomain":"t7test","fqdn":"$FQDN"},
 "acmeAccountUrl":null,"certificate":{"notBefore":"2026-01-01T00:00:00.000Z","notAfter":"2028-01-01T00:00:00.000Z"}}
JSON
chmod 600 "$STATE/state.json"
# The profile patch starts with ONE row: the webserver, on a literal ::1:39080 and no
# TLS, so the plugin's write is what adds the certificate and the 39082 port.
cat > "$PATCH" <<'YAML'
- id: webserver
  name: "@deepseek-ai/dsh-host-webserver"
  config:
    host: ::1
    port: 39080
    compression: gzip
    compressionLevel: 1
    compressionThresholdBytes: 1024
YAML
# `--patch` overlay mounts the plugin row without touching the profile patch above.
cat > "$OVERLAY" <<YAML
- insert:
    - id: dsh-link
      name: dsh-link
      config:
        server: https://127.0.0.1:1
        port: $T7_PORT
        interface: lo0
        addressPollSec: 60
        renewBeforeDays: 30
        # §15: default is `local-ca`; this rig's `server` is unreachable on purpose,
        # so it pins the ACME path it was written for.
        certMode: acme
YAML
mkdir -p "$PROFILE/node_modules"
ln -sfn "$REPO/packages/dsh-link" "$PROFILE/node_modules/dsh-link"
check "profile patch starts with exactly one row" "1" "$(grep -c '^- id:' "$PATCH")"
check "plugin package is linked into the profile" "1" "$([ -e "$PROFILE/node_modules/dsh-link/package.json" ] && echo 1 || echo 0)"

echo "== 3. start dsh (temporary DSH_HOME, --patch overlay)"
DSH_HOME="$DSH_HOME_DIR" DSH_TELEMETRY_DISABLED=1 PATH="$PATH" \
  "$DSH_BIN" --profile web --patch "$OVERLAY" --no-open --host 127.0.0.1 --port "$PORT" \
  > "$LOGS/dsh.log" 2>&1 &
Dsh_PID=$!
echo "$Dsh_PID" > "$RIG/dsh.pid"
# The listener may already have moved to HTTPS by the time the loop runs, so accept
# either port: the row assertions below prove which one the plugin actually wrote.
http_initial=000; https_final=000
for _ in $(seq 1 90); do
  http_initial=$(code "http://[::1]:$PORT/")
  https_final=$(code "https://[::1]:$T7_PORT/")
  { [ "$http_initial" != "000" ] || [ "$https_final" != "000" ]; } && break
  sleep 1
done
check "dsh started a listener (http :$PORT or https :$T7_PORT)" "1" "$({ [ "$http_initial" != "000" ] || [ "$https_final" != "000" ]; } && echo 1 || echo 0)"
check "dsh process still alive after boot" "1" "$(kill -0 "$Dsh_PID" 2>/dev/null && echo 1 || echo 0)"
check "no client-bundle activation failure in the log" "0" "$(grep -c 'client bundles not found\|declares dsh.client but exports no' "$LOGS/dsh.log" || true)"
# DSH's default level filters the plugin's info lines, so activation is proven by the
# written rows below plus the 200 from the Fetch route; here we only assert silence.
check "dsh-link logged no failure while activating" "0" "$(grep -c 'dsh-link' "$LOGS/dsh.log" || true)"

echo "== 4. wait for the three listener rows (edit() through ctx.configEditor)"
ok=0
for _ in $(seq 1 90); do
  if [ "$(grep -c '^- id:' "$PATCH" || true)" = "3" ]; then ok=1; break; fi
  sleep 1
done
check "profile patch now carries three rows" "1" "$ok"
cp "$PATCH" "$LOGS/patch-after.yml"

echo "== 5. assertions on the written rows"
check "rows rewritten" "webserver web-runtime connection" "$(grep '^- id:' "$PATCH" | awk '{print $3}' | tr '\n' ' ' | sed 's/ $//')"
check "webserver keeps its own keys (compression trio)" "3" "$(grep -cE 'compression' "$PATCH")"
check "webserver host preserved (::1)" "1" "$(grep -c 'host: ::1' "$PATCH")"
check "webserver port moved to $T7_PORT" "1" "$(grep -c "port: $T7_PORT" "$PATCH")"
check "webserver tls.certFile is the absolute state-dir path" "1" "$(grep -c "certFile: $STATE/cert.pem" "$PATCH")"
check "webserver tls.keyFile is the absolute state-dir path" "1" "$(grep -c "keyFile: $STATE/key.pem" "$PATCH")"
check "web-runtime publicUrl follows the listener" "1" "$(grep -c "publicUrl: https://\[::1\]:$T7_PORT/" "$PATCH")"
check "connection trustedHosts gained the host FQDN" "1" "$(grep -c "$FQDN" "$PATCH")"
check "dsh process survived the reload (same pid)" "1" "$(kill -0 "$Dsh_PID" 2>/dev/null && echo 1 || echo 0)"

echo "== 6. the listener really moved"
check "HTTPS on [::1]:$T7_PORT answers 401 (no cookie)" "401" "$(code "https://[::1]:$T7_PORT/")"
check "old HTTP listener on [::1]:$PORT is closed" "000" "$(code "http://[::1]:$PORT/")"

echo "== 7. Remote Fetch routes (cookie-authenticated, owner only)"
TOKEN=$(grep -o 'token=[^ ]*' "$LOGS/dsh.log" | head -1 | cut -d= -f2)
if [ -n "$TOKEN" ]; then
  curl -sk -6 -D "$LOGS/connect-headers.txt" -o /dev/null "https://[::1]:$T7_PORT/connect?token=$TOKEN"
  awk 'tolower($1)=="set-cookie:" {sub(/^[^ ]*[ ]+/,""); split($0,a,";"); printf "%s", a[1]}' "$LOGS/connect-headers.txt" > "$LOGS/cookie.txt"
else
  : > "$LOGS/cookie.txt"
fi
check "login cookie obtained over the new HTTPS listener" "1" "$([ -s "$LOGS/cookie.txt" ] && echo 1 || echo 0)"
check "status route requires authentication (401 without a cookie)" "401" "$(curl -sk -6 --max-time 5 -o /dev/null -w '%{http_code}' -X POST "https://[::1]:$T7_PORT/api/dshLink/status" || true)"
curl -sk -6 --max-time 10 -H "Cookie: $(cat "$LOGS/cookie.txt")" -H 'content-type: application/json' \
  -d '{}' -o "$LOGS/status.json" -w '%{http_code}' "https://[::1]:$T7_PORT/api/dshLink/status" > "$LOGS/status.code"
check "POST /api/dshLink/status answers 200" "200" "$(cat "$LOGS/status.code")"
check "status payload is the ready snapshot" "ready" "$("$NODE" -e 'const b=require(process.argv[1]);process.stdout.write(b.ok&&b.data&&b.data.state||"bad")' "$LOGS/status.json" 2>/dev/null || echo bad)"
check "status payload carries the public URL" "https://[::1]:$T7_PORT/" "$("$NODE" -e 'const b=require(process.argv[1]);process.stdout.write((b.data&&b.data.publicUrl)||"none")' "$LOGS/status.json" 2>/dev/null || echo none)"
check "status payload lists the bound host FQDN" "$FQDN" "$("$NODE" -e 'const b=require(process.argv[1]);process.stdout.write((b.data&&b.data.host&&b.data.host.fqdn)||"none")' "$LOGS/status.json" 2>/dev/null || echo none)"
check "probe of an unbound service surfaces a JSON error, not a crash" "502" "$(curl -sk -6 --max-time 10 -H "Cookie: $(cat "$LOGS/cookie.txt")" -H 'content-type: application/json' -d '{}' -o /dev/null -w '%{http_code}' "https://[::1]:$T7_PORT/api/dshLink/probe" || true)"

# §13.2 owner gate, two layers. The framework refuses a non-owner Peer before the
# route handler runs (dsh-client-connection/src/rpc-host.ts:157) — the rig has a
# single owner principal, so that layer cannot be exercised here; the anonymous
# case is the 401 asserted above (/api is mounted auth:'required'). What is
# observable below is the handler's own fence and the confirmation gate.
check "a non-JSON POST is refused by the route fence (403, simple-form CSRF shape)" "403" \
  "$(curl -sk -6 --max-time 10 -H "Cookie: $(cat "$LOGS/cookie.txt")" -H 'content-type: text/plain' \
    -d 'x=1' -o /dev/null -w '%{http_code}' "https://[::1]:$T7_PORT/api/dshLink/status" || true)"
check "a cross-site Origin is refused (403)" "403" \
  "$(curl -sk -6 --max-time 10 -H "Cookie: $(cat "$LOGS/cookie.txt")" -H 'content-type: application/json' \
    -H 'origin: https://evil.test' -d '{}' -o /dev/null -w '%{http_code}' "https://[::1]:$T7_PORT/api/dshLink/status" || true)"
curl -sk -6 --max-time 10 -H "Cookie: $(cat "$LOGS/cookie.txt")" -H 'content-type: application/json' \
  -d '{}' -o "$LOGS/revoke-no-confirm.json" -w '%{http_code}' \
  "https://[::1]:$T7_PORT/api/dshLink/revokeAllDevices" > "$LOGS/revoke-no-confirm.code"
check "revokeAllDevices without {confirm:true} answers 400" "400" "$(cat "$LOGS/revoke-no-confirm.code")"
check "the 400 names confirm_required" "confirm_required" \
  "$("$NODE" -e 'const b=require(process.argv[1]);process.stdout.write((b.error&&b.error.code)||"none")' "$LOGS/revoke-no-confirm.json" 2>/dev/null || echo none)"
check "the 400 message is the fixed text (no exception passthrough)" 'revokeAllDevices requires a {"confirm": true} body' \
  "$("$NODE" -e 'const b=require(process.argv[1]);process.stdout.write((b.error&&b.error.message)||"none")' "$LOGS/revoke-no-confirm.json" 2>/dev/null || echo none)"

echo "== 8. the client bundle is part of the boot graph"
curl -sk -6 -H "Cookie: $(cat "$LOGS/cookie.txt")" -o "$LOGS/index.html" "https://[::1]:$T7_PORT/"
check "HTML carries window.__DSH_BOOT__" "1" "$(grep -c '__DSH_BOOT__' "$LOGS/index.html" || true)"
check "boot graph contains the dsh-link row" "1" "$(grep -c '\"id\":\"dsh-link\"' "$LOGS/index.html" || true)"
check "boot graph names the plugin's client bundle" "1" "$(grep -c 'dsh-link/client.js' "$LOGS/index.html" || true)"
# The graph addresses the bundle through the combo route (`plugins/??<id>/client.js&rev=…`),
# which is the documented `/plugins` form; the bare `/plugins/dsh-link/client.js` is not a route.
BUNDLE_PATH=$("$NODE" -e 'const h=require("fs").readFileSync(process.argv[1],"utf8");const m=/\"id\":\"dsh-link\",\"url\":\"([^\"]+)\"/.exec(h);process.stdout.write(m===null?"":`/${m[1]}`)' "$LOGS/index.html")
check "boot graph exposes a resolvable bundle URL" "1" "$([ -n "$BUNDLE_PATH" ] && echo 1 || echo 0)"
curl -sk -6 -H "Cookie: $(cat "$LOGS/cookie.txt")" -D "$LOGS/bundle-headers.txt" -o "$LOGS/client.js" "https://[::1]:$T7_PORT$BUNDLE_PATH"
check "GET $BUNDLE_PATH answers 200" "1" "$(head -1 "$LOGS/bundle-headers.txt" | grep -c ' 200' || true)"
check "bundle is served as JavaScript" "1" "$(grep -ci '^content-type: text/javascript' "$LOGS/bundle-headers.txt" || true)"
check "bundle registers a module factory" "1" "$(grep -c '__ModuleLoader__.load' "$LOGS/client.js" || true)"
# Two hits on purpose: the module registration id and the settings-slot entry id.
check "bundle registers the dsh-link id (module + slot)" "2" "$(grep -c "id: 'dsh-link'" "$LOGS/client.js" || true)"
check "bundle requires no @deepseek-ai package" "0" "$(grep -c "require('@deepseek-ai" "$LOGS/client.js" || true)"
check "bundle only requires react" "1" "$(grep -c "require('react')" "$LOGS/client.js" || true)"

echo "== 9. clean up"
cleanup
Dsh_PID=""
sleep 1
check "rig dsh process gone" "0" "$(pgrep -f "$RIG/dsh/node_modules/.bin/dsh" | wc -l | tr -d ' ')"
check "no listener left on $T7_PORT" "000" "$(code "https://[::1]:$T7_PORT/")"
check "no listener left on $PORT" "000" "$(code "http://[::1]:$PORT/")"

echo "== result: $pass passed, $fail failed (logs: $LOGS)"
[ "$fail" -eq 0 ]
