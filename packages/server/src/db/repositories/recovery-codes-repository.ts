/**
 * Recovery code repository — data access only.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapNullableTimestamp } from './mapping.js'
import type { RecoveryCodeRow } from './types.js'

interface RecoveryCodeRawRow {
  id: unknown
  device_id: unknown
  code_hash: unknown
  used_at: unknown
}

function mapRecoveryCode(row: RecoveryCodeRawRow): RecoveryCodeRow {
  return {
    id: mapId(row.id),
    deviceId: mapId(row.device_id),
    codeHash: typeof row.code_hash === 'string' ? row.code_hash : '',
    usedAt: mapNullableTimestamp(row.used_at),
  }
}

const COLUMNS = 'id, device_id, code_hash, used_at'

export interface CreateRecoveryCodeInput {
  id: string
  deviceId: string
  codeHash: string
}

export class RecoveryCodesRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert one recovery code hash. */
  async create(input: CreateRecoveryCodeInput): Promise<RecoveryCodeRow> {
    const result = await this.#db.query<RecoveryCodeRawRow>(
      `INSERT INTO recovery_codes (id, device_id, code_hash) VALUES ($1, $2, $3)
       RETURNING ${COLUMNS}`,
      [input.id, input.deviceId, input.codeHash],
    )
    return mapRecoveryCode(result.rows[0]!)
  }

  /** Insert many recovery code hashes in one statement. */
  async createMany(inputs: readonly CreateRecoveryCodeInput[]): Promise<number> {
    if (inputs.length === 0) return 0
    const values: string[] = []
    const params: (string | null)[] = []
    for (const input of inputs) {
      const base = params.length
      values.push(`($${base + 1}, $${base + 2}, $${base + 3})`)
      params.push(input.id, input.deviceId, input.codeHash)
    }
    const result = await this.#db.query(
      `INSERT INTO recovery_codes (id, device_id, code_hash) VALUES ${values.join(', ')}`,
      params,
    )
    return result.rowCount
  }

  /** Find an unused recovery code by its hash. */
  async findUnusedByHash(codeHash: string): Promise<RecoveryCodeRow | null> {
    const result = await this.#db.query<RecoveryCodeRawRow>(
      `SELECT ${COLUMNS} FROM recovery_codes WHERE code_hash = $1 AND used_at IS NULL`,
      [codeHash],
    )
    const row = result.rows[0]
    return row ? mapRecoveryCode(row) : null
  }

  /**
   * Mark a recovery code as used.
   *
   * Compare-and-set on `used_at IS NULL`: only the first consumption succeeds.
   */
  async markUsed(id: string, usedAt: Date): Promise<boolean> {
    const result = await this.#db.query(
      'UPDATE recovery_codes SET used_at = $2 WHERE id = $1 AND used_at IS NULL',
      [id, usedAt],
    )
    return result.rowCount === 1
  }

  /** Count unused recovery codes of a device. */
  async countUnusedByDevice(deviceId: string): Promise<number> {
    const result = await this.#db.query<{ count: unknown }>(
      'SELECT count(*)::int AS count FROM recovery_codes WHERE device_id = $1 AND used_at IS NULL',
      [deviceId],
    )
    return Number(result.rows[0]?.count ?? 0)
  }

  /** Delete all recovery codes of a device. */
  async deleteByDevice(deviceId: string): Promise<number> {
    const result = await this.#db.query('DELETE FROM recovery_codes WHERE device_id = $1', [deviceId])
    return result.rowCount
  }
}
