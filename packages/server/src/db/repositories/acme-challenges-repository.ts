/**
 * ACME challenge repository — data access only.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapTimestamp } from './mapping.js'
import type { AcmeChallengeRow } from './types.js'

interface AcmeChallengeRawRow {
  host_id: unknown
  value: unknown
  created_at: unknown
}

function mapAcmeChallenge(row: AcmeChallengeRawRow): AcmeChallengeRow {
  return {
    hostId: mapId(row.host_id),
    value: typeof row.value === 'string' ? row.value : '',
    createdAt: mapTimestamp(row.created_at),
  }
}

export class AcmeChallengesRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Replace the challenge set of a host with the given values. */
  async replace(hostId: string, values: readonly string[]): Promise<number> {
    await this.#db.query('DELETE FROM acme_challenges WHERE host_id = $1', [hostId])
    if (values.length === 0) return 0
    const params: string[] = [hostId]
    const tuples: string[] = []
    for (const value of values) {
      const base = params.length
      params.push(value)
      tuples.push(`($1, $${base + 1})`)
    }
    const result = await this.#db.query(
      `INSERT INTO acme_challenges (host_id, value) VALUES ${tuples.join(', ')}
       ON CONFLICT DO NOTHING`,
      params,
    )
    return result.rowCount
  }

  /** List the challenge values of a host. */
  async listByHost(hostId: string): Promise<AcmeChallengeRow[]> {
    const result = await this.#db.query<AcmeChallengeRawRow>(
      'SELECT host_id, value, created_at FROM acme_challenges WHERE host_id = $1 ORDER BY value',
      [hostId],
    )
    return result.rows.map(mapAcmeChallenge)
  }

  /** Delete the challenge values of a host. */
  async deleteByHost(hostId: string): Promise<number> {
    const result = await this.#db.query('DELETE FROM acme_challenges WHERE host_id = $1', [hostId])
    return result.rowCount
  }
}
