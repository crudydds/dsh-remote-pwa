/**
 * Passkey repository — data access only.
 */

import type { Queryable } from '../queryable.js'
import { mapBigInt, mapBytes, mapId, mapTextArray, mapTimestamp } from './mapping.js'
import type { PasskeyRow } from './types.js'

interface PasskeyRawRow {
  id: unknown
  device_id: unknown
  credential_id: unknown
  public_key: unknown
  counter: unknown
  transports: unknown
  created_at: unknown
}

function mapPasskey(row: PasskeyRawRow): PasskeyRow {
  return {
    id: mapId(row.id),
    deviceId: mapId(row.device_id),
    credentialId: typeof row.credential_id === 'string' ? row.credential_id : '',
    publicKey: mapBytes(row.public_key),
    counter: mapBigInt(row.counter),
    transports: mapTextArray(row.transports),
    createdAt: mapTimestamp(row.created_at),
  }
}

const COLUMNS = 'id, device_id, credential_id, public_key, counter, transports, created_at'

export interface CreatePasskeyInput {
  id: string
  deviceId: string
  credentialId: string
  /** Raw COSE public key bytes. */
  publicKey: Uint8Array<ArrayBufferLike>
  counter?: number
  transports?: string[]
}

export class PasskeysRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /** Insert a new Passkey credential. */
  async create(input: CreatePasskeyInput): Promise<PasskeyRow> {
    const result = await this.#db.query<PasskeyRawRow>(
      `INSERT INTO passkeys (id, device_id, credential_id, public_key, counter, transports)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING ${COLUMNS}`,
      [
        input.id,
        input.deviceId,
        input.credentialId,
        Buffer.from(input.publicKey),
        input.counter ?? 0,
        input.transports ?? [],
      ],
    )
    return mapPasskey(result.rows[0]!)
  }

  /** Find a Passkey by its credential id. */
  async findByCredentialId(credentialId: string): Promise<PasskeyRow | null> {
    const result = await this.#db.query<PasskeyRawRow>(
      `SELECT ${COLUMNS} FROM passkeys WHERE credential_id = $1`,
      [credentialId],
    )
    const row = result.rows[0]
    return row ? mapPasskey(row) : null
  }

  /** List the Passkeys of a device, oldest first. */
  async listByDevice(deviceId: string): Promise<PasskeyRow[]> {
    const result = await this.#db.query<PasskeyRawRow>(
      `SELECT ${COLUMNS} FROM passkeys WHERE device_id = $1 ORDER BY created_at ASC`,
      [deviceId],
    )
    return result.rows.map(mapPasskey)
  }

  /** Count the Passkeys of a device. */
  async countByDevice(deviceId: string): Promise<number> {
    const result = await this.#db.query<{ count: unknown }>(
      'SELECT count(*)::int AS count FROM passkeys WHERE device_id = $1',
      [deviceId],
    )
    return Number(result.rows[0]?.count ?? 0)
  }

  /**
   * Update the signature counter.
   *
   * Returns `false` when the stored counter is already greater than or equal to
   * the new value — a counter that went backwards is a cloned authenticator.
   */
  async updateCounter(id: string, counter: number): Promise<boolean> {
    const result = await this.#db.query(
      'UPDATE passkeys SET counter = $2 WHERE id = $1 AND counter < $2',
      [id, counter],
    )
    return result.rowCount === 1
  }

  /** Delete all Passkeys of a device (recovery flow). */
  async deleteByDevice(deviceId: string): Promise<number> {
    const result = await this.#db.query('DELETE FROM passkeys WHERE device_id = $1', [deviceId])
    return result.rowCount
  }
}
