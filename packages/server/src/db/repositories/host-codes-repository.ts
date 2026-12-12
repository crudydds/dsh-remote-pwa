/**
 * Host code repository — data access only.
 *
 * Both the visible `hostCode` and the `hostSecret` are stored as SHA-256 digests.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapNullableId, mapTimestamp } from './mapping.js'
import type { HostCodeRow, HostCodeStatus } from './types.js'

interface HostCodeRawRow {
  id: unknown
  code_hash: unknown
  host_secret_hash: unknown
  host_name: unknown
  status: unknown
  device_id: unknown
  host_id: unknown
  expires_at: unknown
  source_ip: unknown
  created_at: unknown
}

const STATUSES: readonly HostCodeStatus[] = ['pending', 'approved', 'denied', 'expired', 'claimed']

function mapHostCode(row: HostCodeRawRow): HostCodeRow {
  const status = STATUSES.includes(row.status as HostCodeStatus)
    ? (row.status as HostCodeStatus)
    : 'pending'
  return {
    id: mapId(row.id),
    codeHash: typeof row.code_hash === 'string' ? row.code_hash : '',
    hostSecretHash: typeof row.host_secret_hash === 'string' ? row.host_secret_hash : '',
    hostName: typeof row.host_name === 'string' ? row.host_name : null,
    status,
    deviceId: mapNullableId(row.device_id),
    hostId: mapNullableId(row.host_id),
    expiresAt: mapTimestamp(row.expires_at),
    sourceIp: typeof row.source_ip === 'string' ? row.source_ip : null,
    createdAt: mapTimestamp(row.created_at),
  }
}

const COLUMNS =
  'id, code_hash, host_secret_hash, host_name, status, device_id, host_id, expires_at, source_ip, created_at'

export interface CreateHostCodeInput {
  id: string
  codeHash: string
  hostSecretHash: string
  hostName?: string | null
  expiresAt: Date
  sourceIp?: string | null
}

export class HostCodesRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new host code. */
  async create(input: CreateHostCodeInput): Promise<HostCodeRow> {
    const result = await this.#db.query<HostCodeRawRow>(
      `INSERT INTO host_codes (id, code_hash, host_secret_hash, host_name, expires_at, source_ip)
       VALUES ($1, $2, $3, $4, $5, $6::inet)
       RETURNING ${COLUMNS}`,
      [
        input.id,
        input.codeHash,
        input.hostSecretHash,
        input.hostName ?? null,
        input.expiresAt,
        input.sourceIp ?? null,
      ],
    )
    return mapHostCode(result.rows[0]!)
  }

  /** Find a host code by id. */
  async findById(id: string): Promise<HostCodeRow | null> {
    const result = await this.#db.query<HostCodeRawRow>(
      `SELECT ${COLUMNS} FROM host_codes WHERE id = $1`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapHostCode(row) : null
  }

  /** Find a host code by the hash of its visible code. */
  async findByCodeHash(codeHash: string): Promise<HostCodeRow | null> {
    const result = await this.#db.query<HostCodeRawRow>(
      `SELECT ${COLUMNS} FROM host_codes WHERE code_hash = $1`,
      [codeHash],
    )
    const row = result.rows[0]
    return row ? mapHostCode(row) : null
  }

  /**
   * Atomically approve a pending host code.
   *
   * Compare-and-set on `status = 'pending'`: only the first approval succeeds,
   * so a code can never be approved twice.
   */
  async approve(id: string, deviceId: string, hostId: string): Promise<boolean> {
    const result = await this.#db.query(
      `UPDATE host_codes SET status = 'approved', device_id = $2, host_id = $3
       WHERE id = $1 AND status = 'pending'`,
      [id, deviceId, hostId],
    )
    return result.rowCount === 1
  }

  /**
   * Atomically deny a pending host code.
   *
   * Compare-and-set on `status = 'pending'`.
   */
  async deny(id: string, deviceId: string): Promise<boolean> {
    const result = await this.#db.query(
      `UPDATE host_codes SET status = 'denied', device_id = $2
       WHERE id = $1 AND status = 'pending'`,
      [id, deviceId],
    )
    return result.rowCount === 1
  }

  /**
   * Mark an approved host code as claimed.
   *
   * Compare-and-set on `status = 'approved'`: the device token is handed out
   * exactly once.
   */
  async markClaimed(id: string): Promise<boolean> {
    const result = await this.#db.query(
      `UPDATE host_codes SET status = 'claimed' WHERE id = $1 AND status = 'approved'`,
      [id],
    )
    return result.rowCount === 1
  }

  /** Mark expired host codes as `expired` (lazy expiry sweep). */
  async expireOverdue(now: Date): Promise<number> {
    const result = await this.#db.query(
      `UPDATE host_codes SET status = 'expired' WHERE status = 'pending' AND expires_at <= $1`,
      [now],
    )
    return result.rowCount
  }
}
