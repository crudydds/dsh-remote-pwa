#!/usr/bin/env bash
# Reproduce the config-editor spike from zero inside the rig:
#   install deps -> start rig dsh (temporary DSH_HOME) -> hold a WebSocket -> edit -> assert -> clean up.
# Exit code 0 means every check passed. Never touches the real $DSH_HOME or the desktop app.
# Env: DSH_RIG (default /tmp/dsh-rig), SPIKE_PORT (default 39080).
set -euo pipefail
cd "$(dirname "$0")"
RIG=${DSH_RIG:-/tmp/dsh-rig}; PORT=${SPIKE_PORT:-39080}; NEW=$((PORT + 1)); CTL=$((PORT + 10)); LOGS=$RIG/logs
mkdir -p "$LOGS"
NODE=$(ls -d "$RIG"/node-v*/bin/node 2>/dev/null | head -1 || true); NODE=${NODE:-$(command -v node)}
export PATH="$(dirname "$NODE"):$PATH"

pass=0; fail=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail + 1)); fi
}
j() { node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{if(!s.trim()){console.log('undefined');process.exit(0)}const v=JSON.parse(s)$1;console.log(v===undefined?'undefined':typeof v==='object'?JSON.stringify(v):v)})"; }
ctl() { curl -s --max-time 20 "http://127.0.0.1:$CTL$1"; }
code() { curl -sk -6 --max-time 5 -o /dev/null -w '%{http_code}' "$@"; }
sum() { md5 -q "$1"; }

echo "== 0. reset"
[ -f "$RIG/dsh.pid" ] && kill "$(cat "$RIG/dsh.pid")" 2>/dev/null || true; sleep 2
chmod -R u+w "$RIG/home" 2>/dev/null || true; rm -rf "$RIG/home/profiles/web" "$RIG/spike-overlay.yml"
PATCH=$RIG/home/profiles/web/cordis.patch.yml

echo "== 1. setup (Node >= 24.22.3, dsh 0.2.3-alpha.4, certs, temp DSH_HOME)"
node setup.mjs > "$LOGS/setup.log" 2>&1 || { tail -20 "$LOGS/setup.log"; exit 1; }
node -v | sed 's/^/node /'

echo "== 2. start rig dsh"
node start.mjs > "$LOGS/dsh.log" 2>&1 & LAUNCHER=$!
for _ in $(seq 1 60); do ctl '/state?view=facts' >/dev/null 2>&1 && break; sleep 1; done
PID=$(cat "$RIG/dsh.pid")
check "profile patch is a pristine [] before the edit" "1" "$(grep -c '^\[\]' "$PATCH" || true)"
check "patch file holds no row override before the edit" "0" "$(grep -c '^- id:' "$PATCH" || true)"

echo "== 3. baseline"
ctl '/state?view=facts' > "$LOGS/facts-before.json"; ctl '/state?view=rows' > "$LOGS/rows-before.json"
ctl '/state?view=facts' | j .facts.webServer.origin > "$LOGS/origin-before.txt"
check "listener origin before" "http://127.0.0.1:$PORT" "$(cat "$LOGS/origin-before.txt")"
check "configEditor.entries() addresses the three rows by their plain ids" "3" "$(ctl '/state?view=entryIds' | grep -oE '"(webserver|web-runtime|connection)"' | sort -u | wc -l | tr -d ' ')"
check "!!js nodes surface as { __jsExpr } in current config (host, port, tls, publicUrl, openBrowser, trustedHosts)" "6" "$(node -e "const r=require('$LOGS/rows-before.json').rows;console.log(JSON.stringify(r.map(x=>x.current).flat()).split('__jsExpr').length-1)")"
check "profile override layer is empty for the rows (all values inherited)" "0" "$(node -e "const r=require('$LOGS/rows-before.json').rows;console.log(r.filter(x=>Object.keys(x.override).length).length)")"

echo "== 4. hold an authenticated WebSocket + keep-alive TCP across the reload"
TOKEN=$(grep -o 'token=[^ ]*' "$LOGS/dsh.log" | head -1 | cut -d= -f2)
curl -s -D "$LOGS/connect-headers.txt" -o /dev/null "http://127.0.0.1:$PORT/connect?token=$TOKEN"
awk 'tolower($1)=="set-cookie:" {sub(/^[^ ]*[ ]+/,""); split($0,a,";"); printf "%s", a[1]}' "$LOGS/connect-headers.txt" > "$LOGS/cookie-header.txt"
node probe-ws.mjs "ws://127.0.0.1:$PORT/api/remote.mux" "$PORT" "$LOGS/cookie-header.txt" > "$LOGS/probe-ws.log" 2>&1 & PROBE=$!
sleep 3
check "WebSocket /api/remote.mux open before the edit" "1" "$(grep -c 'WS OPEN' "$LOGS/probe-ws.log" || true)"

echo "== 5. edit webserver / web-runtime / connection through ctx.configEditor.edit()"
BEFORE=$(sum "$PATCH"); cp "$PATCH" "$LOGS/patch-before.yml"
ctl '/apply' > "$LOGS/apply.json" || true
check "edit() fulfilled for all three rows" "true,true,true" "$(j '.results.map(r=>r.ok)' < "$LOGS/apply.json" | tr -d '[]' | tr ',' ',')"
sleep 3
ctl '/state?view=facts' > "$LOGS/facts-after.json"; ctl '/state?view=rows' > "$LOGS/rows-after.json"
check "dsh process survived (same pid)" "$PID" "$(j .facts.pid < "$LOGS/facts-after.json")"
check "webServer.host / port / protocol after" "::1 $NEW https:" "$(j .facts.webServer.host < "$LOGS/facts-after.json") $(j .facts.webServer.port < "$LOGS/facts-after.json") $(j .facts.webServer.protocol < "$LOGS/facts-after.json")"
check "ctx.webApp.getAdvertisedUrl() follows the new publicUrl" "https://[::1]:$NEW/" "$(j .facts.advertisedUrl < "$LOGS/facts-after.json")"
check "spike plugin itself not re-applied" "1" "$(j .facts.pluginStarts < "$LOGS/facts-after.json")"
RESTARTED=$(j .restarted < "$LOGS/apply.json" | tr -d '[]"'); echo "INFO rows whose fiber uid changed: [$RESTARTED]"
echo "INFO anonymous insert rows raw: $(grep -A4 '"anonymousRows"' "$LOGS/facts-after.json" | tr -d '\n ' | cut -c1-400)"
echo "INFO app-boot/config-reload events: $(j .facts.events < "$LOGS/facts-after.json" | grep -o 'app-boot/config-reload' | wc -l | tr -d ' '), partial-dispose events: $(j .facts.events < "$LOGS/facts-after.json" | grep -o 'partial-dispose' | wc -l | tr -d ' ')"
check "app-boot/config-reload emitted" "1" "$(j .facts.events < "$LOGS/facts-after.json" | grep -qc 'app-boot/config-reload' && echo 1 || echo 0)"

echo "== 6. listener really moved"
check "HTTPS served on [::1]:$NEW (unauthenticated -> 401)" "401" "$(code "https://[::1]:$NEW/")"
check "old listener 127.0.0.1:$PORT closed" "000" "$(code "http://127.0.0.1:$PORT/")"
check "certificate serves the self-signed chain" "1" "$(curl -sk -6 "https://[::1]:$NEW/" -o /dev/null -w '%{ssl_verify_result}' | grep -c . || true)"
curl -sk -6 --max-time 5 -H 'Host: spike.example.test' -o /dev/null -w 'INFO https://[::1]:%{url_effective}\n' "https://[::1]:$NEW/api/x" || true
check "Host: spike.example.test passes the fence (401, not 403)" "401" "$(code -H 'Host: spike.example.test' "https://[::1]:$NEW/api/x")"
check "Host: evil.example still refused by the fence" "403" "$(code -H 'Host: evil.example' "https://[::1]:$NEW/api/x")"
curl -sk -6 -D - -o /dev/null "https://[::1]:$NEW/connect?token=$TOKEN" | awk 'tolower($1)=="set-cookie:" {sub(/^[^ ]*[ ]+/,""); split($0,a,";"); printf "%s", a[1]}' > "$LOGS/cookie-header-https.txt"
check "authenticated request over HTTPS is admitted (404 from the API bridge, not 401/403)" "404" "$(code -H "Cookie: $(cat "$LOGS/cookie-header-https.txt")" "https://[::1]:$NEW/api/spike-probe")"
check "WS probe dropped by the reload" "1" "$(grep -c 'WS CLOSE' "$LOGS/probe-ws.log" || true)"
echo "INFO keep-alive probe: $(grep 'TCP' "$LOGS/probe-ws.log" | tr '\n' ';') (listener idle timeout is 5 s, so only the WS proves the reload drop)"

echo "== 7. persisted patch"
cp "$PATCH" "$LOGS/patch-after.yml"; diff -u "$LOGS/patch-before.yml" "$LOGS/patch-after.yml" > "$LOGS/patch.diff" || true
check "patch now overrides exactly the three rows" "webserver web-runtime connection" "$(grep '^- id:' "$PATCH" | awk '{print $3}' | tr '\n' ' ' | sed 's/ $//')"
check "untouched keys kept (compression trio, surfaceContext, printUrl)" "5" "$(grep -cE 'compression|surfaceContext|printUrl' "$PATCH")"
check "untouched !!js expressions kept as !!js (openBrowser)" "1" "$(grep -c 'openBrowser: !!js' "$PATCH")"
check "literal trustedHosts replaces the !!js flag expression" "1" "$(grep -c 'trustedHosts:$' "$PATCH")"
AFTER=$(sum "$PATCH")

echo "== 8. invalid edits"
ctl '/bad-host' > "$LOGS/bad-host.json"
check "host '::' rejected by the schema (edit rejects, nothing written)" "false" "$(j .result.ok < "$LOGS/bad-host.json")"
echo "INFO bad-host error: $(j .result.error < "$LOGS/bad-host.json" | cut -c1-160)"
check "patch file untouched after schema rejection" "$AFTER" "$(sum "$PATCH")"
ctl '/bad-cert' > "$LOGS/bad-cert.json"
check "missing certificate file rejected (row fails to start)" "false" "$(j .result.ok < "$LOGS/bad-cert.json")"
echo "INFO bad-cert error: $(j .result.error < "$LOGS/bad-cert.json" | cut -c1-200)"
check "patch file restored after the rejected reconciliation" "$AFTER" "$(sum "$PATCH")"
check "listener still HTTPS on [::1]:$NEW after rollback" "401" "$(code "https://[::1]:$NEW/")"
check "process still alive after rollback" "$PID" "$(j .facts.pid < <(ctl '/state?view=facts'))"

echo "== 9. clean up"
kill "$LAUNCHER" 2>/dev/null || true; kill "$PROBE" 2>/dev/null || true
for _ in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null || true
check "rig dsh process gone" "1" "$(kill -0 "$PID" 2>/dev/null && echo 0 || echo 1)"
check "no listener left on $NEW" "000" "$(code "https://[::1]:$NEW/")"
check "no control listener left on $CTL" "000" "$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CTL/state" || true)"
echo "== result: $pass passed, $fail failed (logs: $LOGS)"
[ "$fail" -eq 0 ]
