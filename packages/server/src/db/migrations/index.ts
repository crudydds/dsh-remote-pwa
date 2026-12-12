/**
 * Migration runner.
 *
 * Migrations are numbered SQL files in this directory, applied in filename order.
 * Applied names are recorded in `schema_migrations` so a migration runs once.
 */

import { readdir, readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Queryable } from '../queryable.js'

const MIGRATIONS_DIR = dirname(fileURLToPath(import.meta.url))

const CREATE_MIGRATIONS_TABLE = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  name       text PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
)
`

/** One migration file. */
export interface Migration {
  name: string
  sql: string
}

/** Read the migration files from a directory, sorted by name. */
export async function loadMigrations(directory: string = MIGRATIONS_DIR): Promise<Migration[]> {
  const entries = await readdir(directory)
  const files = entries.filter((entry) => entry.endsWith('.sql')).sort()
  const migrations: Migration[] = []
  for (const file of files) {
    const sql = await readFile(join(directory, file), 'utf8')
    migrations.push({ name: file, sql })
  }
  return migrations
}

/**
 * Apply every migration that has not been applied yet.
 *
 * Returns the names of the migrations applied by this call.
 */
export async function migrate(
  db: Queryable,
  options: { directory?: string } = {},
): Promise<string[]> {
  await db.query(CREATE_MIGRATIONS_TABLE)
  const migrations = await loadMigrations(options.directory)
  const applied: string[] = []
  for (const migration of migrations) {
    const existing = await db.query('SELECT name FROM schema_migrations WHERE name = $1', [
      migration.name,
    ])
    if (existing.rows.length > 0) continue
    await db.transaction(async (tx) => {
      // Multi-statement DDL must go through `exec`: the extended protocol
      // (used by parameterised `query`) rejects more than one statement.
      await tx.exec(migration.sql)
      await tx.query('INSERT INTO schema_migrations (name) VALUES ($1)', [migration.name])
    })
    applied.push(migration.name)
  }
  return applied
}
