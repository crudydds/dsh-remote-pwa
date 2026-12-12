/**
 * Bootstrap repository — the §16 launch-token relay, data access only.
 *
 * The server never sees the token: the plugin encrypts it with each phone's
 * RSA-OAEP public key, so only an opaque ciphertext reaches this layer. Logging
 * and responses must never carry the ciphertext (§16.2).
 */

import type { Queryable } from '../queryable.js'
import { mapTimestamp } from './mapping.js'
import type { DeviceBootstrapCiphertextRow, DeviceBootstrapKeyRow } from './types.js'

interface BootstrapKeyRawRow {
  device_id: unknown
  bootstrap_public_key: unknown
}

interface BootstrapCiphertextRawRow {
  ciphertext: unknown
  updated_at: unknown
}

/** One ciphertext of the batch the plugin uploads for a host (§16.2). */
export interface BootstrapCiphertextInput {
  deviceId: string
  ciphertextB64url: string
}

export class BootstrapRepository {
  readonly #db: Queryable

  constructor(db: Queryable) {
    this.#db = db
  }

  /**
   * List the devices the plugin should encrypt for.
   *
   * Only currently bound, unrevoked devices that have registered a public key
   * qualify; a revoked binding or a device without a key is skipped. The order
   * is stable (`device_id`) so the encrypted batch is reproducible.
   */
  async listKeysForHost(hostId: string): Promise<DeviceBootstrapKeyRow[]> {
    const result = await this.#db.query<BootstrapKeyRawRow>(
      `SELECT d.id AS device_id, d.bootstrap_public_key
       FROM bindings b JOIN devices d ON d.id = b.device_id
       WHERE b.host_id = $1 AND b.revoked_at IS NULL AND d.bootstrap_public_key IS NOT NULL
       ORDER BY d.id ASC`,
      [hostId],
    )
    return result.rows.flatMap((row) => {
      if (typeof row.device_id !== 'string' || typeof row.bootstrap_public_key !== 'string') {
        return []
      }
      return [{ deviceId: row.device_id, publicKeySpkiB64url: row.bootstrap_public_key }]
    })
  }

  /**
   * Replace the whole ciphertext batch of one host, atomically.
   *
   * "Whole batch" is the contract (§16.2): rows missing from `items` are gone,
   * an empty batch clears the host. Delete + insert share one transaction so a
   * concurrent reader never sees a half-replaced batch.
   */
  async replaceForHost(hostId: string, items: readonly BootstrapCiphertextInput[]): Promise<void> {
    await this.#db.transaction(async (tx) => {
      await tx.query('DELETE FROM device_bootstrap_ciphertexts WHERE host_id = $1', [hostId])
      for (const item of items) {
        await tx.query(
          `INSERT INTO device_bootstrap_ciphertexts (device_id, host_id, ciphertext)
           VALUES ($1, $2, $3)`,
          [item.deviceId, hostId, item.ciphertextB64url],
        )
      }
    })
  }

  /** Find one device's ciphertext on one host, or `null` when none is stored. */
  async findForDevice(
    deviceId: string,
    hostId: string,
  ): Promise<DeviceBootstrapCiphertextRow | null> {
    const result = await this.#db.query<BootstrapCiphertextRawRow>(
      `SELECT ciphertext, updated_at FROM device_bootstrap_ciphertexts
       WHERE device_id = $1 AND host_id = $2`,
      [deviceId, hostId],
    )
    const row = result.rows[0]
    if (row === undefined || typeof row.ciphertext !== 'string') return null
    return {
      ciphertextB64url: row.ciphertext,
      updatedAt: mapTimestamp(row.updated_at),
    }
  }
}
