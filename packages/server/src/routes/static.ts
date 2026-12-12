/**
 * Static hosting of the phone UI (`packages/web/dist`) under `/app/`.
 *
 * Hand-written instead of `@fastify/static` because the contract needs exact
 * page→file mapping with the query string preserved (§12.5) and a CSP header on
 * *every* asset (§12.4) — both are three lines here and an option matrix there.
 *
 * | request | file |
 * |---|---|
 * | `GET /`          | 302 → `/app/` |
 * | `GET /app`       | 302 → `/app/` |
 * | `GET /app/`      | `index.html` |
 * | `GET /app/bind`  | `bind.html` (query preserved) |
 * | `GET /app/hosts` | `hosts.html` |
 * | `GET /app/host`  | `host.html` |
 * | `GET /app/<file>`| `<file>` (`vendor/**` included) |
 */

import { readFile } from 'node:fs/promises'
import { extname, join, resolve, sep } from 'node:path'

import type { FastifyInstance, FastifyReply } from 'fastify'

/**
 * The exact CSP from docs/CONTRACTS.md §12.4.
 *
 * `connect-src` allows any `https:`/`http:` origin because the phone self-check
 * fetches `https://<fqdn>:<port>` directly. Still no `unsafe-inline` anywhere.
 */
export const APP_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; " +
  "connect-src 'self' https: http:; frame-ancestors 'none'; base-uri 'none'; " +
  "form-action 'self'"

/** Extensionless page path → file name (§12.5). */
const PAGE_FILES: Readonly<Record<string, string>> = {
  '': 'index.html',
  bind: 'bind.html',
  hosts: 'hosts.html',
  host: 'host.html',
}

const CONTENT_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
}

function contentTypeOf(file: string): string {
  return CONTENT_TYPES[extname(file).toLowerCase()] ?? 'application/octet-stream'
}

function applyAppHeaders(reply: FastifyReply): void {
  reply.header('content-security-policy', APP_CSP)
  reply.header('x-content-type-options', 'nosniff')
  reply.header('referrer-policy', 'no-referrer')
  reply.header('x-frame-options', 'DENY')
  // Pages are cacheable, but a stale HTML must not pin an old bundle forever.
  reply.header('cache-control', 'no-cache')
}

/** Resolve a URL path to a file inside `distDir`, rejecting traversal. */
function resolveAsset(distDir: string, segments: readonly string[]): string | null {
  const root = resolve(distDir)
  const target = resolve(join(root, ...segments))
  if (target !== root && !target.startsWith(root + sep)) return null
  return target
}

export function registerStaticRoutes(app: FastifyInstance, distDir: string): void {
  app.get('/', async (_request, reply) => {
    void reply.redirect('/app/', 302)
  })

  app.get('/app', async (_request, reply) => {
    void reply.redirect('/app/', 302)
  })

  // `verificationUri` uses `/bind?code=…`; forward it to the mounted SPA path
  // while preserving the query string verbatim.
  app.get('/bind', async (request, reply) => {
    const queryIndex = request.url.indexOf('?')
    const suffix = queryIndex >= 0 ? request.url.slice(queryIndex) : ''
    void reply.redirect(`/app/bind${suffix}`, 302)
  })

  app.get('/app/*', async (request, reply) => {
    applyAppHeaders(reply)
    const raw = (request.params as { '*'?: string })['*'] ?? ''
    let pathname: string
    try {
      pathname = decodeURIComponent(raw)
    } catch {
      void reply.code(400).type('text/plain; charset=utf-8').send('Bad Request')
      return
    }

    const segments = pathname.split('/').filter((segment) => segment.length > 0)
    // §12.5: extensionless page paths map to their HTML file; everything else
    // (assets, `vendor/**`) is served verbatim from the dist root.
    let targetSegments: string[]
    if (segments.length === 0) {
      targetSegments = [PAGE_FILES[''] as string]
    } else if (segments.length === 1) {
      const page = PAGE_FILES[segments[0] as string]
      targetSegments = page === undefined ? segments : [page]
    } else {
      targetSegments = segments
    }
    if (targetSegments.some((segment) => segment === '..' || segment === '.')) {
      void reply.code(404).type('text/plain; charset=utf-8').send('Not Found')
      return
    }

    const asset = resolveAsset(distDir, targetSegments)
    if (asset === null) {
      void reply.code(404).type('text/plain; charset=utf-8').send('Not Found')
      return
    }
    try {
      const body = await readFile(asset)
      void reply.type(contentTypeOf(asset)).send(body)
    } catch {
      void reply.code(404).type('text/plain; charset=utf-8').send('Not Found')
    }
  })
}
