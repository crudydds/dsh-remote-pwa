# syntax=docker/dockerfile:1.7
#
# @dsh-link/server production image (docs/TASKS.md T9, docs/DEPLOY.md).
#
# Build from the repository root:
#   docker build -f deploy/Dockerfile -t dsh-link-server:local .
#
# Three stages keep the runtime image small and non-root:
#   base    – Node 24 + the exact pnpm version that wrote pnpm-lock.yaml
#   build   – frozen install, shared/web/server artifacts (`build-dist.mjs`)
#   runtime – pruned app only, runs as the unprivileged `node` user (uid 1000)
#
# `packages/server/scripts/build-dist.mjs` is mandatory: plain `tsc` drops the
# `.sql` migrations and every database route then fails with "relation does not
# exist" while /v1/healthz still answers 200 (the first T8 e2e failure).

ARG NODE_IMAGE=node:24-slim

# --------------------------------------------------------------------------
# base
# --------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS base
ARG PNPM_VERSION=11.28.5
ARG NPM_REGISTRY=https://registry.npmmirror.com
ENV PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH \
    CI=1 \
    NODE_ENV=development
# npm ships with the official image; corepack is deprecated, so pin pnpm here.
RUN npm install --global --no-fund --no-audit \
      --registry="${NPM_REGISTRY}" "pnpm@${PNPM_VERSION}" \
 && npm cache clean --force \
 && pnpm --version

# --------------------------------------------------------------------------
# build
# --------------------------------------------------------------------------
FROM base AS build
WORKDIR /repo
# Manifests first: the dependency layer is cached until a lockfile changes.
COPY .npmrc package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/server/package.json packages/server/
COPY packages/web/package.json packages/web/
COPY packages/dsh-link/package.json packages/dsh-link/
# The plugin package (`dsh-link`) pulls native modules (node-pty/koffi) whose
# build scripts pnpm 11 refuses to run unattended; the server image needs none
# of them, so install every project except that one.
RUN pnpm install --frozen-lockfile --filter '!dsh-link'
COPY packages ./packages
RUN pnpm --filter @dsh-link/shared build \
 && pnpm --filter @dsh-link/web build \
 && node packages/server/scripts/build-dist.mjs \
 && test -f packages/server/dist/main.js \
 && test -f packages/server/dist/db/migrations/001_core.sql \
 && test -f packages/web/dist/index.html
# Drop devDependencies so the runtime stage only copies production code.
RUN pnpm install --prod --frozen-lockfile --ignore-scripts --filter '!dsh-link'

# --------------------------------------------------------------------------
# runtime
# --------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production \
    PORT=8080 \
    HOST=0.0.0.0 \
    WEB_DIST=/app/packages/web/dist
WORKDIR /app
# node_modules keeps pnpm's relative symlinks; `packages/**` carries the
# workspace links plus the three build outputs. Everything is owned by `node`.
COPY --from=build --chown=node:node /repo/package.json /repo/pnpm-lock.yaml ./
COPY --from=build --chown=node:node /repo/node_modules ./node_modules
COPY --from=build --chown=node:node /repo/packages ./packages

USER node
EXPOSE 8080

# `/v1/healthz` is cheap by design (no database access, contract §1).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/v1/healthz').then((r)=>{process.exit(r.ok?0:1)}).catch(()=>{process.exit(1)})"

# SIGTERM is drained by main.ts (10s budget); `init: true` in compose reaps.
CMD ["node", "packages/server/dist/main.js"]
