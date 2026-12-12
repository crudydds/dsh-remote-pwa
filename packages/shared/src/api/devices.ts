import { z } from 'zod'
import {
  BindingIdSchema,
  EmptyBodySchema,
  FqdnSchema,
  HostIdSchema,
  IPv6AddressSchema,
  IsoDateTimeSchema,
  PortSchema,
} from './common.js'
import { ProbeResultSchema } from './hosts.js'

/** Phone-side endpoints, docs/CONTRACTS.md §2.4. */

/** GET /v1/devices/me/hosts */
export const DeviceHostSummarySchema = z.object({
  hostId: HostIdSchema,
  fqdn: FqdnSchema,
  /** Null until the host has reported an address (§15: the phone dials this, not DNS). */
  ipv6: IPv6AddressSchema.nullable(),
  /** Null until the host has reported an address. */
  port: PortSchema.nullable(),
  online: z.boolean(),
  lastSeenAt: IsoDateTimeSchema.nullable(),
  certNotAfter: IsoDateTimeSchema.nullable(),
  probe: ProbeResultSchema.nullable(),
  /** §15: true when the host uploaded the local CA certificate for installation. */
  hasCa: z.boolean(),
  /** §12.3: lets the phone unbind this host without a second lookup. */
  bindingId: BindingIdSchema.optional(),
})

export type DeviceHostSummary = z.infer<typeof DeviceHostSummarySchema>

export const DeviceHostsResponseSchema = z.object({
  hosts: z.array(DeviceHostSummarySchema),
})

export type DeviceHostsResponse = z.infer<typeof DeviceHostsResponseSchema>

/** DELETE /v1/bindings/{bindingId} — 204 */
export const BindingDeleteRequestSchema = EmptyBodySchema
