/**
 * Rate-limit event repository — data access only.
 *
 * The domain layer counts the events in a sliding window; this repository only
 * records and prunes them.
 */

import type { Queryable } from '../queryable.js'

export interface RecordRateLimitEventInput {
  bucket: string
  key: string
  createdAt: Date
}

export class RateLimitRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Record one request against a bucket. */
  async record(input: RecordRateLimitEventInput): Promise<void> {
    await this.#db.query(
      'INSERT INTO rate_limit_events (bucket, key, created_at) VALUES ($1, $2, $3)',
      [input.bucket, input.key, input.createdAt],
    )
  }

  /** Count the events of a bucket/key inside a time window. */
  async countSince(bucket: string, key: string, since: Date): Promise<number> {
    const result = await this.#db.query<{ count: unknown }>(
      `SELECT count(*)::int AS count FROM rate_limit_events
       WHERE bucket = $1 AND key = $2 AND created_at >= $3`,
      [bucket, key, since],
    )
    return Number(result.rows[0]?.count ?? 0)
  }

  /** Delete the events older than a cutoff. */
  async prune(before: Date): Promise<number> {
    const result = await this.#db.query('DELETE FROM rate_limit_events WHERE created_at < $1', [
      before,
    ])
    return result.rowCount
  }
}
