/**
 * Device repository — data access only.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapJson, mapNullableTimestamp, mapTimestamp } from './mapping.js'
import type { DeviceRow, DeviceStatus } from './types.js'

interface DeviceRawRow {
  id: unknown
  public_key_jwk: unknown
  name: unknown
  platform: unknown
  status: unknown
  bootstrap_public_key: unknown
  created_at: unknown
  last_seen_at: unknown
}

function mapDevice(row: DeviceRawRow): DeviceRow {
  const status = row.status === 'revoked' ? 'revoked' : ('active' as DeviceStatus)
  return {
    id: mapId(row.id),
    publicKeyJwk: mapJson(row.public_key_jwk),
    name: typeof row.name === 'string' ? row.name : '',
    platform: typeof row.platform === 'string' ? row.platform : '',
    status,
    // §16: dedicated RSA-OAEP key, nullable until the phone registers it.
    bootstrapPublicKey:
      typeof row.bootstrap_public_key === 'string' ? row.bootstrap_public_key : null,
    createdAt: mapTimestamp(row.created_at),
    lastSeenAt: mapNullableTimestamp(row.last_seen_at),
  }
}

const COLUMNS =
  'id, public_key_jwk, name, platform, status, bootstrap_public_key, created_at, last_seen_at'

export interface CreateDeviceInput {
  id: string
  publicKeyJwk: unknown
  name: string
  platform: string
}

export class DevicesRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new device. */
  async create(input: CreateDeviceInput): Promise<DeviceRow> {
    const result = await this.#db.query<DeviceRawRow>(
      `INSERT INTO devices (id, public_key_jwk, name, platform, status)
       VALUES ($1, $2, $3, $4, 'active')
       RETURNING ${COLUMNS}`,
      [input.id, JSON.stringify(input.publicKeyJwk), input.name, input.platform],
    )
    return mapDevice(result.rows[0]!)
  }

  /** Find a device by id. */
  async findById(id: string): Promise<DeviceRow | null> {
    const result = await this.#db.query<DeviceRawRow>(
      `SELECT ${COLUMNS} FROM devices WHERE id = $1`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapDevice(row) : null
  }

  /** Find a device by its public key JWK. */
  async findByPublicKeyJwk(jwk: unknown): Promise<DeviceRow | null> {
    const result = await this.#db.query<DeviceRawRow>(
      `SELECT ${COLUMNS} FROM devices WHERE public_key_jwk = $1`,
      [JSON.stringify(jwk)],
    )
    const row = result.rows[0]
    return row ? mapDevice(row) : null
  }

  /**
   * Rotate the device public key in place, keeping the same `deviceId`.
   *
   * Used by the recovery flow: the device identity survives, the key material
   * does not.
   */
  async rotatePublicKey(id: string, jwk: unknown, name: string, platform: string): Promise<boolean> {
    const result = await this.#db.query(
      `UPDATE devices SET public_key_jwk = $2, name = $3, platform = $4 WHERE id = $1`,
      [id, JSON.stringify(jwk), name, platform],
    )
    return result.rowCount === 1
  }

  /**
   * Overwrite the §16 bootstrap public key (last write wins).
   *
   * The phone re-registers its key on every launch, so this is an upsert of one
   * column rather than a new device identity.
   */
  async setBootstrapPublicKey(id: string, publicKey: string): Promise<boolean> {
    const result = await this.#db.query(
      'UPDATE devices SET bootstrap_public_key = $2 WHERE id = $1',
      [id, publicKey],
    )
    return result.rowCount === 1
  }

  /** Read one device's §16 bootstrap public key, or `null` when not registered. */
  async findBootstrapPublicKey(id: string): Promise<string | null> {
    const result = await this.#db.query<{ bootstrap_public_key: unknown }>(
      'SELECT bootstrap_public_key FROM devices WHERE id = $1',
      [id],
    )
    const row = result.rows[0]
    if (row === undefined) return null
    return typeof row.bootstrap_public_key === 'string' ? row.bootstrap_public_key : null
  }

  /** Refresh the last-seen timestamp. */
  async touchLastSeen(id: string, seenAt: Date): Promise<boolean> {
    const result = await this.#db.query('UPDATE devices SET last_seen_at = $2 WHERE id = $1', [
      id,
      seenAt,
    ])
    return result.rowCount === 1
  }

  /** Revoke a device (status becomes `revoked`). */
  async revoke(id: string): Promise<boolean> {
    const result = await this.#db.query(`UPDATE devices SET status = 'revoked' WHERE id = $1`, [id])
    return result.rowCount === 1
  }
}
