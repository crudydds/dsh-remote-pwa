/**
 * Binding repository — data access only.
 *
 * The `(device_id, host_id)` uniqueness is enforced by the partial unique index
 * `bindings_device_host_active_uq` (`revoked_at IS NULL`).
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapNullableTimestamp, mapTimestamp } from './mapping.js'
import type { BindingRow } from './types.js'

interface BindingRawRow {
  id: unknown
  device_id: unknown
  host_id: unknown
  bound_at: unknown
  revoked_at: unknown
}

function mapBinding(row: BindingRawRow): BindingRow {
  return {
    id: mapId(row.id),
    deviceId: mapId(row.device_id),
    hostId: mapId(row.host_id),
    boundAt: mapTimestamp(row.bound_at),
    revokedAt: mapNullableTimestamp(row.revoked_at),
  }
}

const COLUMNS = 'id, device_id, host_id, bound_at, revoked_at'

export interface CreateBindingInput {
  id: string
  deviceId: string
  hostId: string
}

export interface BindingWithDevice extends BindingRow {
  deviceName: string
  devicePlatform: string
}

export class BindingsRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /**
   * Insert a binding.
   *
   * A duplicate active binding violates the partial unique index; the caller
   * treats that as "already bound".
   */
  async create(input: CreateBindingInput): Promise<BindingRow> {
    const result = await this.#db.query<BindingRawRow>(
      `INSERT INTO bindings (id, device_id, host_id) VALUES ($1, $2, $3) RETURNING ${COLUMNS}`,
      [input.id, input.deviceId, input.hostId],
    )
    return mapBinding(result.rows[0]!)
  }

  /** Find an active binding by id. */
  async findById(id: string): Promise<BindingRow | null> {
    const result = await this.#db.query<BindingRawRow>(
      `SELECT ${COLUMNS} FROM bindings WHERE id = $1 AND revoked_at IS NULL`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapBinding(row) : null
  }

  /** Find the active binding between a device and a host. */
  async findActive(deviceId: string, hostId: string): Promise<BindingRow | null> {
    const result = await this.#db.query<BindingRawRow>(
      `SELECT ${COLUMNS} FROM bindings
       WHERE device_id = $1 AND host_id = $2 AND revoked_at IS NULL`,
      [deviceId, hostId],
    )
    const row = result.rows[0]
    return row ? mapBinding(row) : null
  }

  /** List the live bindings of a device, with the device metadata joined in. */
  async listByDevice(deviceId: string): Promise<BindingWithDevice[]> {
    const result = await this.#db.query<BindingRawRow & { device_name: unknown; device_platform: unknown }>(
      `SELECT b.id, b.device_id, b.host_id, b.bound_at, b.revoked_at,
              d.name AS device_name, d.platform AS device_platform
       FROM bindings b JOIN devices d ON d.id = b.device_id
       WHERE b.device_id = $1 AND b.revoked_at IS NULL
       ORDER BY b.bound_at ASC`,
      [deviceId],
    )
    return result.rows.map((row) => ({
      ...mapBinding(row),
      deviceName: typeof row.device_name === 'string' ? row.device_name : '',
      devicePlatform: typeof row.device_platform === 'string' ? row.device_platform : '',
    }))
  }

  /** List the live bindings of a host, with the device metadata joined in. */
  async listByHost(hostId: string): Promise<BindingWithDevice[]> {
    const result = await this.#db.query<BindingRawRow & { device_name: unknown; device_platform: unknown }>(
      `SELECT b.id, b.device_id, b.host_id, b.bound_at, b.revoked_at,
              d.name AS device_name, d.platform AS device_platform
       FROM bindings b JOIN devices d ON d.id = b.device_id
       WHERE b.host_id = $1 AND b.revoked_at IS NULL
       ORDER BY b.bound_at ASC`,
      [hostId],
    )
    return result.rows.map((row) => ({
      ...mapBinding(row),
      deviceName: typeof row.device_name === 'string' ? row.device_name : '',
      devicePlatform: typeof row.device_platform === 'string' ? row.device_platform : '',
    }))
  }

  /** Revoke one binding (soft delete, keeps the history row). */
  async revoke(id: string, revokedAt: Date): Promise<boolean> {
    const result = await this.#db.query(
      'UPDATE bindings SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL',
      [id, revokedAt],
    )
    return result.rowCount === 1
  }

  /** Revoke every binding of a device. */
  async revokeByDevice(deviceId: string, revokedAt: Date): Promise<number> {
    const result = await this.#db.query(
      'UPDATE bindings SET revoked_at = $2 WHERE device_id = $1 AND revoked_at IS NULL',
      [deviceId, revokedAt],
    )
    return result.rowCount
  }

  /** Revoke every binding of a host. */
  async revokeByHost(hostId: string, revokedAt: Date): Promise<number> {
    const result = await this.#db.query(
      'UPDATE bindings SET revoked_at = $2 WHERE host_id = $1 AND revoked_at IS NULL',
      [hostId, revokedAt],
    )
    return result.rowCount
  }
}
