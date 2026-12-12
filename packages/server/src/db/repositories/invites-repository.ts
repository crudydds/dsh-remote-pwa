/**
 * Invite repository — data access only.
 *
 * Business rules (single use, expiry) live in `src/domain/invites.ts`.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapJson, mapNullableId, mapNullableTimestamp, mapTimestamp } from './mapping.js'
import type { InviteRow } from './types.js'

interface InviteRawRow {
  id: unknown
  code_hash: unknown
  label: unknown
  expires_at: unknown
  used_at: unknown
  used_by_device: unknown
  created_at: unknown
}

function mapInvite(row: InviteRawRow): InviteRow {
  return {
    id: mapId(row.id),
    codeHash: typeof row.code_hash === 'string' ? row.code_hash : '',
    label: typeof row.label === 'string' ? row.label : null,
    expiresAt: mapNullableTimestamp(row.expires_at),
    usedAt: mapNullableTimestamp(row.used_at),
    usedByDevice: mapNullableId(row.used_by_device),
    createdAt: mapTimestamp(row.created_at),
  }
}

const COLUMNS = 'id, code_hash, label, expires_at, used_at, used_by_device, created_at'

export interface CreateInviteInput {
  id: string
  codeHash: string
  label?: string | null
  expiresAt?: Date | null
}

export class InvitesRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new invite. */
  async create(input: CreateInviteInput): Promise<InviteRow> {
    const result = await this.#db.query<InviteRawRow>(
      `INSERT INTO invites (id, code_hash, label, expires_at) VALUES ($1, $2, $3, $4)
       RETURNING ${COLUMNS}`,
      [input.id, input.codeHash, input.label ?? null, input.expiresAt ?? null],
    )
    return mapInvite(result.rows[0]!)
  }

  /** Find an invite by its code hash. */
  async findByCodeHash(codeHash: string): Promise<InviteRow | null> {
    const result = await this.#db.query<InviteRawRow>(
      `SELECT ${COLUMNS} FROM invites WHERE code_hash = $1`,
      [codeHash],
    )
    const row = result.rows[0]
    return row ? mapInvite(row) : null
  }

  /** Find an invite by id. */
  async findById(id: string): Promise<InviteRow | null> {
    const result = await this.#db.query<InviteRawRow>(
      `SELECT ${COLUMNS} FROM invites WHERE id = $1`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapInvite(row) : null
  }

  /** List invites, newest first. */
  async list(limit = 200): Promise<InviteRow[]> {
    const result = await this.#db.query<InviteRawRow>(
      `SELECT ${COLUMNS} FROM invites ORDER BY created_at DESC LIMIT $1`,
      [limit],
    )
    return result.rows.map(mapInvite)
  }

  /**
   * Mark the invite as used by a device.
   *
   * The `used_at IS NULL` predicate makes this a compare-and-set: a second
   * redemption updates zero rows and the caller sees `false`.
   */
  async markUsed(id: string, deviceId: string, usedAt: Date): Promise<boolean> {
    const result = await this.#db.query(
      `UPDATE invites SET used_at = $2, used_by_device = $3
       WHERE id = $1 AND used_at IS NULL`,
      [id, usedAt, deviceId],
    )
    return result.rowCount === 1
  }

  /** Revoke an unused invite (soft delete: marks it used so it cannot be redeemed). */
  async revoke(id: string, revokedAt: Date): Promise<boolean> {
    const result = await this.#db.query(
      `UPDATE invites SET used_at = $2 WHERE id = $1 AND used_at IS NULL`,
      [id, revokedAt],
    )
    return result.rowCount === 1
  }

  /** Read the raw jsonb payload of an invite detail (used by tests). */
  async rawDetail(id: string): Promise<unknown> {
    const result = await this.#db.query<{ detail: unknown }>(
      'SELECT label AS detail FROM invites WHERE id = $1',
      [id],
    )
    return mapJson(result.rows[0]?.detail)
  }
}
