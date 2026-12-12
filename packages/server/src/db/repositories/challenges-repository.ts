/**
 * Challenge repository — data access only.
 *
 * The `consume` operation is the single-use gate: it updates a row only when
 * `used_at IS NULL`, so a second consumption affects zero rows.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapNullableTimestamp, mapTimestamp } from './mapping.js'
import type { ChallengeRow } from './types.js'

interface ChallengeRawRow {
  id: unknown
  device_id: unknown
  challenge: unknown
  expires_at: unknown
  used_at: unknown
}

function mapChallenge(row: ChallengeRawRow): ChallengeRow {
  return {
    id: mapId(row.id),
    deviceId: mapId(row.device_id),
    challenge: typeof row.challenge === 'string' ? row.challenge : '',
    expiresAt: mapTimestamp(row.expires_at),
    usedAt: mapNullableTimestamp(row.used_at),
  }
}

const COLUMNS = 'id, device_id, challenge, expires_at, used_at'

export interface CreateChallengeInput {
  id: string
  deviceId: string
  challenge: string
  expiresAt: Date
}

export class ChallengesRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new challenge. */
  async create(input: CreateChallengeInput): Promise<ChallengeRow> {
    const result = await this.#db.query<ChallengeRawRow>(
      `INSERT INTO challenges (id, device_id, challenge, expires_at) VALUES ($1, $2, $3, $4)
       RETURNING ${COLUMNS}`,
      [input.id, input.deviceId, input.challenge, input.expiresAt],
    )
    return mapChallenge(result.rows[0]!)
  }

  /** Find a challenge by its value, regardless of use state. */
  async findByChallenge(challenge: string): Promise<ChallengeRow | null> {
    const result = await this.#db.query<ChallengeRawRow>(
      `SELECT ${COLUMNS} FROM challenges WHERE challenge = $1`,
      [challenge],
    )
    const row = result.rows[0]
    return row ? mapChallenge(row) : null
  }

  /**
   * Atomically consume a challenge.
   *
   * Returns the consumed row, or `null` when the challenge does not exist, was
   * already used, or has expired.
   */
  async consume(challenge: string, usedAt: Date): Promise<ChallengeRow | null> {
    const result = await this.#db.query<ChallengeRawRow>(
      `UPDATE challenges SET used_at = $2
       WHERE challenge = $1 AND used_at IS NULL AND expires_at > $2
       RETURNING ${COLUMNS}`,
      [challenge, usedAt],
    )
    const row = result.rows[0]
    return row ? mapChallenge(row) : null
  }

  /** Delete the expired challenges of a device. */
  async deleteExpired(deviceId: string, now: Date): Promise<number> {
    const result = await this.#db.query(
      'DELETE FROM challenges WHERE device_id = $1 AND expires_at <= $2',
      [deviceId, now],
    )
    return result.rowCount
  }
}
