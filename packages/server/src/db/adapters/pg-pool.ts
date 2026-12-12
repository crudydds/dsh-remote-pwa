/**
 * Production adapter: `pg` Pool -> `Queryable`.
 *
 * This is the only place in the server that knows about the `pg` driver. The
 * domain layer never sees it.
 */

import pg from 'pg'

import type { Queryable, SqlParam, SqlResult, SqlRow, SqlRowLike } from '../queryable.js'

const { Pool: PgPool } = pg

export type { Pool } from 'pg'

/** Create a `pg` pool for the given connection string. */
export function createPgPool(connectionString: string): pg.Pool {
  return new PgPool({ connectionString })
}

/**
 * Wrap a `pg` pool in the `Queryable` interface used by the repositories.
 */
export class PgQueryable implements Queryable {
  readonly #pool: pg.Pool

  constructor(pool: pg.Pool) {
    this.#pool = pool
  }

  async query<Row extends SqlRowLike = SqlRow>(
    sql: string,
    params: readonly SqlParam[] = [],
  ): Promise<SqlResult<Row>> {
    const result = await this.#pool.query(sql, params as unknown[])
    return { rows: result.rows as Row[], rowCount: result.rowCount ?? result.rows.length }
  }

  async exec(sql: string): Promise<void> {
    await this.#pool.query(sql)
  }

  async transaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T> {
    const client = await this.#pool.connect()
    try {
      await client.query('BEGIN')
      const result = await fn(new TransactionQueryable(client))
      await client.query('COMMIT')
      return result
    } catch (error) {
      try {
        await client.query('ROLLBACK')
      } catch {
        // The connection is already broken; the original error is the useful one.
      }
      throw error
    } finally {
      client.release()
    }
  }
}

/** A `Queryable` bound to one client, used inside a transaction. */
class TransactionQueryable implements Queryable {
  readonly #client: pg.PoolClient

  constructor(client: pg.PoolClient) {
    this.#client = client
  }

  async query<Row extends SqlRowLike = SqlRow>(
    sql: string,
    params: readonly SqlParam[] = [],
  ): Promise<SqlResult<Row>> {
    const result = await this.#client.query(sql, params as unknown[])
    return { rows: result.rows as Row[], rowCount: result.rowCount ?? result.rows.length }
  }

  async exec(sql: string): Promise<void> {
    await this.#client.query(sql)
  }

  async transaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T> {
    // Nested transactions reuse the outer one (no savepoints).
    return fn(this)
  }
}
