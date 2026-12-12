/**
 * The single data-access seam of the server.
 *
 * Repositories are written against `Queryable` only, so the same repository code
 * runs against a production `pg` Pool and against an in-process PGlite database
 * in tests. Nothing in this module imports a driver: the adapters live in
 * `./adapters/`.
 */

/** A parameter value accepted by the SQL dialect. */
export type SqlParam = string | number | boolean | null | Date | Uint8Array | SqlParam[]

/** One result row, as returned by the driver. */
export type SqlRow = Record<string, unknown>

/**
 * A typed result row.
 *
 * Row interfaces in the repositories do not carry an index signature, so the
 * generic constraint is expressed structurally instead of via `extends`.
 */
export type SqlRowLike = object

/** Result of a single statement. */
export interface SqlResult<Row extends SqlRowLike = SqlRow> {
  rows: Row[]
  rowCount: number
}

/**
 * The minimal database surface the repositories need.
 *
 * `transaction` runs `fn` inside a transaction and commits when it resolves,
 * rolls back when it rejects.
 */
export interface Queryable {
  query<Row extends SqlRowLike = SqlRow>(
    sql: string,
    params?: readonly SqlParam[],
  ): Promise<SqlResult<Row>>
  /**
   * Run one or more statements without parameters.
   *
   * The extended protocol rejects multi-statement strings, so migrations and
   * other DDL scripts need this path.
   */
  exec(sql: string): Promise<void>
  transaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T>
}

/** Narrow an unknown driver value to a plain object row. */
export function asRow(value: unknown): SqlRow {
  return typeof value === 'object' && value !== null ? (value as SqlRow) : {}
}

/** Read a `timestamptz` column as an ISO-8601 UTC string, or `null`. */
export function readTimestamp(value: unknown): string | null {
  if (value === null || value === undefined) return null
  if (value instanceof Date) return value.toISOString()
  if (typeof value === 'string') return new Date(value).toISOString()
  return null
}

/** Read a `timestamptz` column as a `Date`, or `null`. */
export function readDate(value: unknown): Date | null {
  if (value === null || value === undefined) return null
  if (value instanceof Date) return value
  if (typeof value === 'string') return new Date(value)
  return null
}

/** Read a `uuid` column as a string, or `null`. */
export function readId(value: unknown): string | null {
  if (typeof value === 'string') return value
  if (value instanceof Uint8Array) return null
  return null
}

/** Read a `bytea` column as a `Uint8Array`, or `null`. */
export function readBytes(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value
  if (value instanceof ArrayBuffer) return new Uint8Array(value)
  if (typeof value === 'string') {
    // `pg` returns bytea as a hex string with the `\x` prefix.
    if (value.startsWith('\\x')) return new Uint8Array(Buffer.from(value.slice(2), 'hex'))
    return new Uint8Array(Buffer.from(value, 'binary'))
  }
  if (Array.isArray(value)) return Uint8Array.from(value as number[])
  return null
}
