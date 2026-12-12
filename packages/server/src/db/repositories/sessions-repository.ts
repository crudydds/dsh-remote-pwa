/**
 * Session repository — data access only.
 *
 * Session tokens are stored as SHA-256 digests; the plaintext is returned once
 * at creation time and never again.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapNullableTimestamp, mapTimestamp } from './mapping.js'
import type { SessionRow } from './types.js'

interface SessionRawRow {
  id: unknown
  token_hash: unknown
  device_id: unknown
  stepup_at: unknown
  expires_at: unknown
  created_at: unknown
}

function mapSession(row: SessionRawRow): SessionRow {
  return {
    id: mapId(row.id),
    tokenHash: typeof row.token_hash === 'string' ? row.token_hash : '',
    deviceId: mapId(row.device_id),
    stepupAt: mapNullableTimestamp(row.stepup_at),
    expiresAt: mapTimestamp(row.expires_at),
    createdAt: mapTimestamp(row.created_at),
  }
}

const COLUMNS = 'id, token_hash, device_id, stepup_at, expires_at, created_at'

export interface CreateSessionInput {
  id: string
  tokenHash: string
  deviceId: string
  expiresAt: Date
}

export class SessionsRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new session. */
  async create(input: CreateSessionInput): Promise<SessionRow> {
    const result = await this.#db.query<SessionRawRow>(
      `INSERT INTO sessions (id, token_hash, device_id, expires_at) VALUES ($1, $2, $3, $4)
       RETURNING ${COLUMNS}`,
      [input.id, input.tokenHash, input.deviceId, input.expiresAt],
    )
    return mapSession(result.rows[0]!)
  }

  /** Find a session by id. */
  async findById(id: string): Promise<SessionRow | null> {
    const result = await this.#db.query<SessionRawRow>(
      `SELECT ${COLUMNS} FROM sessions WHERE id = $1`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapSession(row) : null
  }

  /** Find a session by its token hash, regardless of expiry. */
  async findByTokenHash(tokenHash: string): Promise<SessionRow | null> {
    const result = await this.#db.query<SessionRawRow>(
      `SELECT ${COLUMNS} FROM sessions WHERE token_hash = $1`,
      [tokenHash],
    )
    const row = result.rows[0]
    return row ? mapSession(row) : null
  }

  /** Mark a session as stepped up (recent Passkey assertion). */
  async setStepup(id: string, stepupAt: Date): Promise<boolean> {
    const result = await this.#db.query('UPDATE sessions SET stepup_at = $2 WHERE id = $1', [
      id,
      stepupAt,
    ])
    return result.rowCount === 1
  }

  /** Delete one session. */
  async delete(id: string): Promise<boolean> {
    const result = await this.#db.query('DELETE FROM sessions WHERE id = $1', [id])
    return result.rowCount === 1
  }

  /** Delete every session of a device. */
  async deleteByDevice(deviceId: string): Promise<number> {
    const result = await this.#db.query('DELETE FROM sessions WHERE device_id = $1', [deviceId])
    return result.rowCount
  }
}
