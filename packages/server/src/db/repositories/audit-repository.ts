/**
 * Audit log repository — data access only (append-only).
 */

import type { Queryable } from '../queryable.js'
import { mapJson, mapNullableId, mapTimestamp } from './mapping.js'
import type { AuditActorKind, AuditRow } from './types.js'

interface AuditRawRow {
  id: unknown
  actor_kind: unknown
  actor_id: unknown
  host_id: unknown
  action: unknown
  detail: unknown
  source_ip: unknown
  created_at: unknown
}

function mapAudit(row: AuditRawRow): AuditRow {
  const actorKind = (
    ['device', 'host', 'admin', 'system'].includes(String(row.actor_kind))
      ? row.actor_kind
      : 'system'
  ) as AuditActorKind
  return {
    id: Number(row.id ?? 0),
    actorKind,
    actorId: mapNullableId(row.actor_id),
    hostId: mapNullableId(row.host_id),
    action: typeof row.action === 'string' ? row.action : '',
    detail: mapJson(row.detail),
    sourceIp: typeof row.source_ip === 'string' ? row.source_ip : null,
    createdAt: mapTimestamp(row.created_at),
  }
}

const COLUMNS = 'id, actor_kind, actor_id, host_id, action, detail, source_ip, created_at'

export interface WriteAuditInput {
  actorKind: AuditActorKind
  actorId?: string | null
  hostId?: string | null
  action: string
  detail?: unknown
  sourceIp?: string | null
}

export class AuditRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Append one audit row. */
  async write(input: WriteAuditInput): Promise<AuditRow> {
    const result = await this.#db.query<AuditRawRow>(
      `INSERT INTO audit_log (actor_kind, actor_id, host_id, action, detail, source_ip)
       VALUES ($1, $2, $3, $4, $5, $6::inet)
       RETURNING ${COLUMNS}`,
      [
        input.actorKind,
        input.actorId ?? null,
        input.hostId ?? null,
        input.action,
        input.detail === undefined ? null : JSON.stringify(input.detail),
        input.sourceIp ?? null,
      ],
    )
    return mapAudit(result.rows[0]!)
  }

  /** List audit rows, newest first, optionally filtered by action. */
  async list(options: { action?: string; limit?: number } = {}): Promise<AuditRow[]> {
    const limit = options.limit ?? 500
    const result = options.action
      ? await this.#db.query<AuditRawRow>(
          `SELECT ${COLUMNS} FROM audit_log WHERE action = $1 ORDER BY id DESC LIMIT $2`,
          [options.action, limit],
        )
      : await this.#db.query<AuditRawRow>(
          `SELECT ${COLUMNS} FROM audit_log ORDER BY id DESC LIMIT $1`,
          [limit],
        )
    return result.rows.map(mapAudit)
  }

  /** Count the rows with a given action. */
  async countByAction(action: string): Promise<number> {
    const result = await this.#db.query<{ count: unknown }>(
      'SELECT count(*)::int AS count FROM audit_log WHERE action = $1',
      [action],
    )
    return Number(result.rows[0]?.count ?? 0)
  }
}
