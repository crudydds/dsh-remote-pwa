/**
 * Route registry.
 *
 * One module per resource (docs/TASKS.md T4); this file only wires them up so
 * `app.ts` never grows a second route table.
 */

import type { FastifyInstance } from 'fastify'

import { registerAdminRoutes } from './admin.js'
import { registerDeviceRoutes } from './devices.js'
import { registerHealthRoutes } from './health.js'
import { registerHostCodeRoutes } from './host-codes.js'
import { registerHostRoutes } from './hosts.js'
import { registerIdentityRoutes } from './identity.js'
import type { RouteDeps } from './deps.js'

export function registerRoutes(app: FastifyInstance, deps: RouteDeps): void {
  registerHealthRoutes(app, deps)
  registerIdentityRoutes(app, deps)
  registerDeviceRoutes(app, deps)
  registerHostCodeRoutes(app, deps)
  registerHostRoutes(app, deps)
  registerAdminRoutes(app, deps)
}

export type { RouteDeps }
