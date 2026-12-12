/**
 * Host repository — data access only.
 */

import type { Queryable } from '../queryable.js'
import { mapId, mapJson, mapNullableTimestamp, mapTimestamp } from './mapping.js'
import type { HostRow } from './types.js'

interface HostRawRow {
  id: unknown
  subdomain: unknown
  fqdn: unknown
  token_hash: unknown
  ipv6: unknown
  port: unknown
  last_seen_at: unknown
  cert_not_before: unknown
  cert_not_after: unknown
  ca_pem: unknown
  probe_status: unknown
  created_at: unknown
  deleted_at: unknown
}

function mapHost(row: HostRawRow): HostRow {
  return {
    id: mapId(row.id),
    subdomain: typeof row.subdomain === 'string' ? row.subdomain : '',
    fqdn: typeof row.fqdn === 'string' ? row.fqdn : '',
    tokenHash: typeof row.token_hash === 'string' ? row.token_hash : '',
    ipv6: typeof row.ipv6 === 'string' ? row.ipv6 : null,
    port: typeof row.port === 'number' ? row.port : null,
    lastSeenAt: mapNullableTimestamp(row.last_seen_at),
    certNotBefore: mapNullableTimestamp(row.cert_not_before),
    certNotAfter: mapNullableTimestamp(row.cert_not_after),
    caPem: typeof row.ca_pem === 'string' ? row.ca_pem : null,
    probeStatus: mapJson(row.probe_status),
    createdAt: mapTimestamp(row.created_at),
    deletedAt: mapNullableTimestamp(row.deleted_at),
  }
}

const COLUMNS =
  'id, subdomain, fqdn, token_hash, ipv6, port, last_seen_at, cert_not_before, cert_not_after, ca_pem, probe_status, created_at, deleted_at'

export interface CreateHostInput {
  id: string
  subdomain: string
  fqdn: string
  tokenHash: string
}

export class HostsRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new host. */
  async create(input: CreateHostInput): Promise<HostRow> {
    const result = await this.#db.query<HostRawRow>(
      `INSERT INTO hosts (id, subdomain, fqdn, token_hash) VALUES ($1, $2, $3, $4)
       RETURNING ${COLUMNS}`,
      [input.id, input.subdomain, input.fqdn, input.tokenHash],
    )
    return mapHost(result.rows[0]!)
  }

  /** Find a host by id (including soft-deleted hosts). */
  async findById(id: string): Promise<HostRow | null> {
    const result = await this.#db.query<HostRawRow>(
      `SELECT ${COLUMNS} FROM hosts WHERE id = $1`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapHost(row) : null
  }

  /** Find a live (not deleted) host by id. */
  async findLiveById(id: string): Promise<HostRow | null> {
    const result = await this.#db.query<HostRawRow>(
      `SELECT ${COLUMNS} FROM hosts WHERE id = $1 AND deleted_at IS NULL`,
      [id],
    )
    const row = result.rows[0]
    return row ? mapHost(row) : null
  }

  /** Find a live host by its device-token hash. */
  async findByTokenHash(tokenHash: string): Promise<HostRow | null> {
    const result = await this.#db.query<HostRawRow>(
      `SELECT ${COLUMNS} FROM hosts WHERE token_hash = $1 AND deleted_at IS NULL`,
      [tokenHash],
    )
    const row = result.rows[0]
    return row ? mapHost(row) : null
  }

  /** Check whether a subdomain label is already taken. */
  async subdomainExists(subdomain: string): Promise<boolean> {
    const result = await this.#db.query('SELECT 1 AS present FROM hosts WHERE subdomain = $1', [
      subdomain,
    ])
    return result.rows.length > 0
  }

  /** Replace the device-token hash of a host (used when a token is handed out). */
  async rotateToken(id: string, tokenHash: string): Promise<boolean> {
    const result = await this.#db.query('UPDATE hosts SET token_hash = $2 WHERE id = $1', [
      id,
      tokenHash,
    ])
    return result.rowCount === 1
  }

  /** Update the address and last-seen timestamp of a host. */
  async updateAddress(id: string, ipv6: string, port: number, seenAt: Date): Promise<boolean> {
    const result = await this.#db.query(
      'UPDATE hosts SET ipv6 = $2::inet, port = $3, last_seen_at = $4 WHERE id = $1',
      [id, ipv6, port, seenAt],
    )
    return result.rowCount === 1
  }

  /** Refresh only the last-seen timestamp (idempotent address report). */
  async touchLastSeen(id: string, seenAt: Date): Promise<boolean> {
    const result = await this.#db.query('UPDATE hosts SET last_seen_at = $2 WHERE id = $1', [
      id,
      seenAt,
    ])
    return result.rowCount === 1
  }

  /**
   * Update the certificate validity window.
   *
   * `caPem` is optional and three-state (§15): `undefined` leaves the stored CA
   * untouched, a string replaces it, `null` clears it.
   */
  async updateCertificate(
    id: string,
    notBefore: Date,
    notAfter: Date,
    caPem?: string | null,
  ): Promise<boolean> {
    const result =
      caPem === undefined
        ? await this.#db.query(
            'UPDATE hosts SET cert_not_before = $2, cert_not_after = $3 WHERE id = $1',
            [id, notBefore, notAfter],
          )
        : await this.#db.query(
            'UPDATE hosts SET cert_not_before = $2, cert_not_after = $3, ca_pem = $4 WHERE id = $1',
            [id, notBefore, notAfter, caPem],
          )
    return result.rowCount === 1
  }

  /** Store the latest probe result. */
  async updateProbeStatus(id: string, status: unknown): Promise<boolean> {
    const result = await this.#db.query('UPDATE hosts SET probe_status = $2 WHERE id = $1', [
      id,
      JSON.stringify(status),
    ])
    return result.rowCount === 1
  }

  /** Soft-delete a host. */
  async softDelete(id: string, deletedAt: Date): Promise<boolean> {
    const result = await this.#db.query(
      'UPDATE hosts SET deleted_at = $2 WHERE id = $1 AND deleted_at IS NULL',
      [id, deletedAt],
    )
    return result.rowCount === 1
  }

  /** List live hosts. */
  async list(limit = 500): Promise<HostRow[]> {
    const result = await this.#db.query<HostRawRow>(
      `SELECT ${COLUMNS} FROM hosts WHERE deleted_at IS NULL ORDER BY created_at DESC LIMIT $1`,
      [limit],
    )
    return result.rows.map(mapHost)
  }
}
