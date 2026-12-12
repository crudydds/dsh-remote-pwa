#!/usr/bin/env bash
# §15 local-CA gate: build the artifacts the scenario consumes, then prove the
# phone's trust path end to end (host CA -> IP SAN leaf -> TLS -> ca.pem download).
#
# Artifacts:
#   packages/shared/dist    — ESM build the plugin imports
#   packages/dsh-link/dist  — the plugin the rig loads from the profile
#   packages/web/dist       — static phone app (the server's WEB_DIST default)
#   packages/server/dist    — server + migrations (`node dist/main.js`), incl. 005_host_ca.sql
#
# Node: the rig Node is preferred (the harness spawns the rig's `dsh` with
# dirname(NODE) first on PATH). Override with E2E_NODE=<path>.
# Env: LOCALCA_KEEP=1 keeps the workdir, LOCALCA_TMP=<dir> fixes it, DSH_RIG=<dir>.
set -euo pipefail
cd "$(dirname "$0")"
REPO=$(cd ../.. && pwd)
RIG=${DSH_RIG:-/tmp/dsh-rig}

if [ -z "${E2E_NODE:-}" ]; then
  for candidate in "$RIG"/node-v*/bin/node; do
    [ -x "$candidate" ] && E2E_NODE=$candidate && break
  done
fi
if [ -z "${E2E_NODE:-}" ]; then
  E2E_NODE=$(command -v node || true)
fi
[ -n "${E2E_NODE:-}" ] && [ -x "$E2E_NODE" ] || { echo "run-localca-e2e: no usable node (set E2E_NODE)" >&2; exit 1; }
export PATH="$(dirname "$E2E_NODE"):$PATH"

if [ ! -x "$RIG/dsh/node_modules/.bin/dsh" ]; then
  echo "run-localca-e2e: rig missing, running scripts/rig/setup.mjs" >&2
  "$E2E_NODE" "$REPO/scripts/rig/setup.mjs" >/dev/null
fi

echo "run-localca-e2e: node $("$E2E_NODE" --version)"
"$E2E_NODE" "$REPO/node_modules/typescript/bin/tsc" -p "$REPO/packages/shared/tsconfig.build.json"
"$E2E_NODE" "$REPO/node_modules/typescript/bin/tsc" -p "$REPO/packages/dsh-link/tsconfig.build.json"
"$E2E_NODE" "$REPO/packages/web/scripts/build.mjs"
"$E2E_NODE" "$REPO/packages/server/scripts/build-dist.mjs"

export E2E_NODE
exec "$E2E_NODE" "$REPO/scripts/e2e/localca-e2e.mjs" "$@"
