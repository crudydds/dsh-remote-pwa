/**
 * Test adapter: `@electric-sql/pglite` -> `Queryable`.
 *
 * PGlite is a real PostgreSQL build compiled to WebAssembly, so the same SQL
 * runs here and in production. Tests point `dataDir` at a temporary directory
 * (or use an in-memory database) and never touch the real `$DSH_HOME`.
 */

import { PGlite } from '@electric-sql/pglite'

import type { Queryable, SqlParam, SqlResult, SqlRow, SqlRowLike } from '../queryable.js'

export interface PGliteQueryableOptions {
  /** Directory for the on-disk database. Omit for an in-memory database. */
  dataDir?: string
}

/**
 * Wrap a PGlite instance in the `Queryable` interface used by the repositories.
 */
export class PGliteQueryable implements Queryable {
  readonly #db: PGlite

  constructor(db: PGlite) {
    this.#db = db
  }

  /** Open a PGlite database (in-memory when `dataDir` is omitted). */
  static async open(options: PGliteQueryableOptions = {}): Promise<PGliteQueryable> {
    const db = options.dataDir ? new PGlite({ dataDir: options.dataDir }) : new PGlite()
    await db.waitReady
    return new PGliteQueryable(db)
  }

  /** The underlying PGlite instance (used by the migration runner and tests). */
  get db(): PGlite {
    return this.#db
  }

  async query<Row extends SqlRowLike = SqlRow>(
    sql: string,
    params: readonly SqlParam[] = [],
  ): Promise<SqlResult<Row>> {
    const result = await this.#db.query(sql, params as unknown[])
    return {
      rows: result.rows as Row[],
      rowCount: result.rowCount ?? result.affectedRows ?? result.rows.length,
    }
  }

  async exec(sql: string): Promise<void> {
    await this.#db.exec(sql)
  }

  async transaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T> {
    return this.#db.transaction(async (tx) => fn(new PGliteTransactionQueryable(tx)))
  }

  /** Close the database and release its resources. */
  async close(): Promise<void> {
    await this.#db.close()
  }
}

/** A `Queryable` bound to one PGlite transaction. */
class PGliteTransactionQueryable implements Queryable {
  readonly #tx: {
    query<T>(query: string, params?: unknown[]): Promise<{ rows: T[]; rowCount?: number; affectedRows?: number }>
    exec(query: string): Promise<unknown>
  }

  constructor(tx: {
    query<T>(query: string, params?: unknown[]): Promise<{ rows: T[]; rowCount?: number; affectedRows?: number }>
    exec(query: string): Promise<unknown>
  }) {
    this.#tx = tx
  }

  async query<Row extends SqlRowLike = SqlRow>(
    sql: string,
    params: readonly SqlParam[] = [],
  ): Promise<SqlResult<Row>> {
    const result = await this.#tx.query(sql, params as unknown[])
    return {
      rows: result.rows as Row[],
      rowCount: result.rowCount ?? result.affectedRows ?? result.rows.length,
    }
  }

  async exec(sql: string): Promise<void> {
    await this.#tx.exec(sql)
  }

  async transaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T> {
    // Nested transactions reuse the outer one (no savepoints).
    return fn(this)
  }
}
