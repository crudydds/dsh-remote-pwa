/**
 * `GET /v1/healthz` — the only unauthenticated read (docs/CONTRACTS.md §1).
 *
 * Deliberately cheap: no database access, so a monitoring probe cannot amplify
 * into a query storm and cannot fail because of a slow query.
 */

import type { FastifyInstance } from 'fastify'
import { HealthResponseSchema } from '@dsh-link/shared'

import type { RouteDeps } from './deps.js'
import { sendParsed } from './errors.js'

export function registerHealthRoutes(app: FastifyInstance, deps: RouteDeps): void {
  app.get('/v1/healthz', async (_request, reply) => {
    sendParsed(reply, HealthResponseSchema, { ok: true, version: deps.version })
  })
}
