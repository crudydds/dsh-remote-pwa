/**
 * Migration runner — docs/CONTRACTS.md §3 / §15.3.
 *
 * `005_host_ca.sql` adds `hosts.ca_pem`. The statement must be re-runnable (the
 * runner records applied names, but a half-applied deployment must not brick a
 * second run) and the column must survive a repository round trip.
 */

import { randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterEach, describe, expect, it } from 'vitest'

import { PGliteQueryable } from '../src/db/adapters/pglite.js'
import { loadMigrations, migrate } from '../src/db/migrations/index.js'
import { sha256Hex } from '../src/domain/crypto.js'
import { createTestContext, type TestContext } from './harness.js'

const CA_PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'

describe('migrations', () => {
  const cleanups: (() => Promise<void>)[] = []

  afterEach(async () => {
    for (const cleanup of cleanups.splice(0)) await cleanup()
  })

  async function openDatabase(): Promise<{ db: PGliteQueryable; dir: string }> {
    const dir = await mkdtemp(join(tmpdir(), 'dsh-link-migrations-test-'))
    const db = await PGliteQueryable.open({ dataDir: dir })
    cleanups.push(async () => {
      await db.close()
      await rm(dir, { recursive: true, force: true })
    })
    return { db, dir }
  }

  it('applies 005 once and is idempotent across runs', async () => {
    const { db } = await openDatabase()
    const first = await migrate(db)
    expect(first).toContain('005_host_ca.sql')

    const second = await migrate(db)
    expect(second).toEqual([])

    const columns = await db.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns
       WHERE table_name = 'hosts' AND column_name = 'ca_pem'`,
    )
    expect(columns.rows).toEqual([{ column_name: 'ca_pem' }])
  }, 30_000)

  it('runs the 005 SQL twice without error (re-entrant DDL)', async () => {
    const { db } = await openDatabase()
    await migrate(db)
    const sql = (await loadMigrations()).find((migration) => migration.name === '005_host_ca.sql')
    expect(sql).toBeDefined()

    await expect(db.exec(sql!.sql)).resolves.toBeUndefined()
    await expect(db.exec(sql!.sql)).resolves.toBeUndefined()
  }, 30_000)

  it('round-trips ca_pem and keeps it when a certificate update omits it', async () => {
    const harness: TestContext = await createTestContext()
    cleanups.push(harness.cleanup)
    const host = await harness.repos.hosts.create({
      id: randomUUID(),
      subdomain: 'ca1abc',
      fqdn: 'ca1abc.dsh.example.com',
      tokenHash: sha256Hex('token-a'),
    })
    expect(host.caPem).toBeNull()

    await harness.repos.hosts.updateCertificate(
      host.id,
      new Date('2026-01-01T00:00:00.000Z'),
      new Date('2026-04-01T00:00:00.000Z'),
      CA_PEM,
    )
    expect((await harness.repos.hosts.findById(host.id))?.caPem).toBe(CA_PEM)

    // Omitted caPem leaves the stored CA untouched.
    await harness.repos.hosts.updateCertificate(
      host.id,
      new Date('2026-02-01T00:00:00.000Z'),
      new Date('2026-05-01T00:00:00.000Z'),
    )
    expect((await harness.repos.hosts.findById(host.id))?.caPem).toBe(CA_PEM)

    // Explicit null clears it.
    await harness.repos.hosts.updateCertificate(
      host.id,
      new Date('2026-03-01T00:00:00.000Z'),
      new Date('2026-06-01T00:00:00.000Z'),
      null,
    )
    expect((await harness.repos.hosts.findById(host.id))?.caPem).toBeNull()
  }, 30_000)

  it('applies 006 once and is idempotent across runs', async () => {
    const { db } = await openDatabase()
    const first = await migrate(db)
    expect(first).toContain('006_device_bootstrap.sql')

    const second = await migrate(db)
    expect(second).toEqual([])

    const columns = await db.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'devices'
         AND column_name = 'bootstrap_public_key'`,
    )
    expect(columns.rows).toEqual([{ column_name: 'bootstrap_public_key' }])

    const tables = await db.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables
       WHERE table_schema = 'public' AND table_name = 'device_bootstrap_ciphertexts'`,
    )
    expect(tables.rows).toEqual([{ table_name: 'device_bootstrap_ciphertexts' }])
  }, 30_000)

  it('runs the 006 SQL twice without error (re-entrant DDL)', async () => {
    const { db } = await openDatabase()
    await migrate(db)
    const sql = (await loadMigrations()).find(
      (migration) => migration.name === '006_device_bootstrap.sql',
    )
    expect(sql).toBeDefined()

    await expect(db.exec(sql!.sql)).resolves.toBeUndefined()
    await expect(db.exec(sql!.sql)).resolves.toBeUndefined()
  }, 30_000)

  it('round-trips the §16 bootstrap public key on devices', async () => {
    const harness: TestContext = await createTestContext()
    cleanups.push(harness.cleanup)
    const device = await harness.repos.devices.create({
      id: randomUUID(),
      publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x-device', y: 'y-device' },
      name: 'Pixel',
      platform: 'android',
    })
    expect(device.bootstrapPublicKey).toBeNull()

    const key = `spki-${'k'.repeat(256)}`
    expect(await harness.repos.devices.setBootstrapPublicKey(device.id, key)).toBe(true)
    expect((await harness.repos.devices.findById(device.id))?.bootstrapPublicKey).toBe(key)
    expect(await harness.repos.devices.findBootstrapPublicKey(device.id)).toBe(key)
  }, 30_000)
})
