/**
 * Host-code domain: request -> approve/deny -> poll for the device token.
 *
 * Contract §2.2 and ruling §9.4: the token returned by approval is only a
 * candidate (its hash is stored); the first successful poll rotates the hash and
 * returns the plaintext exactly once. A second poll is always rejected.
 */

import { randomUUID } from 'node:crypto'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { BASE32_ALPHABET } from '@dsh-link/shared'

import { sha256Hex } from '../src/domain/crypto.js'
import {
  approveHostCode,
  claimHostCodeToken,
  createHostCode,
  denyHostCode,
  lookupHostCode,
} from '../src/domain/host-codes.js'
import { createTestContext, type TestContext } from './harness.js'

const CODE_PATTERN = new RegExp(`^[${BASE32_ALPHABET}]{8}$`)
const SUBDOMAIN_PATTERN = new RegExp(`^[${BASE32_ALPHABET.toLowerCase()}]{6}$`)

/** Insert a device row directly (the host-code flow only needs an existing id). */
async function seedDevice(harness: TestContext): Promise<string> {
  const id = randomUUID()
  await harness.repos.devices.create({
    id,
    publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'seed-x', y: 'seed-y' },
    name: 'Pixel',
    platform: 'android',
  })
  return id
}

describe('host codes', () => {
  let harness: TestContext

  beforeEach(async () => {
    harness = await createTestContext()
  })

  afterEach(async () => {
    await harness.cleanup()
  })

  it('issues a code once and stores only digests', async () => {
    const created = await createHostCode(harness.ctx, { hostName: 'studio', sourceIp: '203.0.113.7' })

    expect(created.hostCode).toMatch(CODE_PATTERN)
    expect(created.hostSecret).toHaveLength(43)
    expect(created.verificationUri).toBe(
      `https://api.example.com/bind?code=${created.hostCode}`,
    )
    // 5 minutes from the TestClock epoch.
    expect(created.expiresAt).toBe('2026-01-01T00:05:00.000Z')
    expect(created.pollIntervalMs).toBe(2000)

    const rows = await harness.raw<{ code_hash: string; host_secret_hash: string }>(
      'SELECT code_hash, host_secret_hash FROM host_codes WHERE id = $1',
      [created.codeId],
    )
    expect(rows).toHaveLength(1)
    expect(rows[0]!.code_hash).toBe(sha256Hex(created.hostCode))
    expect(rows[0]!.host_secret_hash).toBe(sha256Hex(created.hostSecret))
    // No plaintext secret anywhere in the row.
    expect(JSON.stringify(rows)).not.toContain(created.hostSecret)
    expect(JSON.stringify(rows)).not.toContain(created.hostCode)
  })

  it('looks a code up with user typing tolerances', async () => {
    const created = await createHostCode(harness.ctx, {})
    const typed = created.hostCode.toLowerCase().replace(/(.{4})/, '$1-')
    const lookup = await lookupHostCode(harness.ctx, { hostCode: typed })
    expect(lookup.codeId).toBe(created.codeId)
    expect(lookup.status).toBe('pending')
    expect(lookup.hostName).toBeNull()
  })

  it('expires after five minutes and reports it to both lookup and poll', async () => {
    const created = await createHostCode(harness.ctx, {})
    const deviceId = await seedDevice(harness)

    harness.clock.advance(5 * 60 * 1000)

    expect(await lookupHostCode(harness.ctx, { hostCode: created.hostCode })).toMatchObject({
      status: 'expired',
    })
    // Poll answers with the `expired` error code.
    await expect(
      claimHostCodeToken(harness.ctx, {
        codeId: created.codeId,
        hostSecret: created.hostSecret,
      }),
    ).rejects.toMatchObject({ code: 'expired' })
    // And it can no longer be approved.
    await expect(
      approveHostCode(harness.ctx, { codeId: created.codeId, deviceId }),
    ).rejects.toMatchObject({ code: 'conflict' })
  })

  it('can only be approved once', async () => {
    const created = await createHostCode(harness.ctx, { hostName: 'studio' })
    const deviceId = await seedDevice(harness)

    const approved = await approveHostCode(harness.ctx, { codeId: created.codeId, deviceId })
    expect(approved.fqdn).toBe(`${approved.subdomain}.dsh.example.com`)
    expect(approved.subdomain).toMatch(SUBDOMAIN_PATTERN)

    await expect(
      approveHostCode(harness.ctx, { codeId: created.codeId, deviceId }),
    ).rejects.toMatchObject({ code: 'conflict' })

    // The rejected second approval must not have created a second host.
    const hosts = await harness.raw('SELECT id FROM hosts')
    expect(hosts).toHaveLength(1)
    expect(await lookupHostCode(harness.ctx, { hostCode: created.hostCode })).toMatchObject({
      status: 'approved',
    })
  })

  it('rejects polling for a denied code with forbidden', async () => {
    const created = await createHostCode(harness.ctx, {})
    const deviceId = await seedDevice(harness)

    await denyHostCode(harness.ctx, { codeId: created.codeId, deviceId })
    expect(await lookupHostCode(harness.ctx, { hostCode: created.hostCode })).toMatchObject({
      status: 'denied',
    })
    await expect(
      claimHostCodeToken(harness.ctx, {
        codeId: created.codeId,
        hostSecret: created.hostSecret,
      }),
    ).rejects.toMatchObject({ code: 'forbidden' })
    // Denying twice is a conflict.
    await expect(
      denyHostCode(harness.ctx, { codeId: created.codeId, deviceId }),
    ).rejects.toMatchObject({ code: 'conflict' })
    // A denied code never becomes a host.
    expect(await harness.raw('SELECT id FROM hosts')).toHaveLength(0)
  })

  it('hands the device token out exactly once and rotates the stored hash', async () => {
    const created = await createHostCode(harness.ctx, { hostName: 'studio' })
    const deviceId = await seedDevice(harness)
    const approved = await approveHostCode(harness.ctx, { codeId: created.codeId, deviceId })

    // The approval only stored a *candidate* token hash.
    const before = await harness.raw<{ token_hash: string }>(
      'SELECT token_hash FROM hosts WHERE id = $1',
      [approved.hostId],
    )
    expect(before).toHaveLength(1)

    const claimed = await claimHostCodeToken(harness.ctx, {
      codeId: created.codeId,
      hostSecret: created.hostSecret,
    })
    expect(claimed).toMatchObject({
      status: 'claimed',
      hostId: approved.hostId,
      subdomain: approved.subdomain,
      fqdn: approved.fqdn,
    })
    if (claimed.status !== 'claimed') throw new Error('expected a claimed result')
    expect(claimed.deviceToken).toHaveLength(43)

    // Ruling §9.4: the candidate hash is replaced by the claimed token's hash.
    const after = await harness.raw<{ token_hash: string }>(
      'SELECT token_hash FROM hosts WHERE id = $1',
      [approved.hostId],
    )
    expect(after[0]!.token_hash).not.toBe(before[0]!.token_hash)
    expect(after[0]!.token_hash).toBe(sha256Hex(claimed.deviceToken))

    // A second poll is rejected: the token is handed out once.
    await expect(
      claimHostCodeToken(harness.ctx, {
        codeId: created.codeId,
        hostSecret: created.hostSecret,
      }),
    ).rejects.toMatchObject({ code: 'forbidden' })
    expect(await lookupHostCode(harness.ctx, { hostCode: created.hostCode })).toMatchObject({
      status: 'claimed',
    })
  })

  it('rejects a second claim within 60 seconds (ruling §9.4)', async () => {
    const created = await createHostCode(harness.ctx, {})
    const deviceId = await seedDevice(harness)
    await approveHostCode(harness.ctx, { codeId: created.codeId, deviceId })

    harness.clock.advance(60 * 1000)
    const first = await claimHostCodeToken(harness.ctx, {
      codeId: created.codeId,
      hostSecret: created.hostSecret,
    })
    expect(first.status).toBe('claimed')

    harness.clock.advance(60 * 1000)
    await expect(
      claimHostCodeToken(harness.ctx, {
        codeId: created.codeId,
        hostSecret: created.hostSecret,
      }),
    ).rejects.toMatchObject({ code: 'forbidden' })
  })

  it('rejects a wrong host secret', async () => {
    const created = await createHostCode(harness.ctx, {})
    const deviceId = await seedDevice(harness)
    await approveHostCode(harness.ctx, { codeId: created.codeId, deviceId })

    await expect(
      claimHostCodeToken(harness.ctx, { codeId: created.codeId, hostSecret: 'wrong' }),
    ).rejects.toMatchObject({ code: 'forbidden' })
  })

  it('rejects unknown codes and code ids', async () => {
    await expect(lookupHostCode(harness.ctx, { hostCode: 'AAAA-AAAA' })).rejects.toMatchObject({
      code: 'not_found',
    })
    await expect(
      approveHostCode(harness.ctx, { codeId: randomUUID(), deviceId: randomUUID() }),
    ).rejects.toMatchObject({ code: 'not_found' })
    await expect(
      claimHostCodeToken(harness.ctx, { codeId: randomUUID(), hostSecret: 'secret' }),
    ).rejects.toMatchObject({ code: 'not_found' })
  })

  it('writes the create/approve/deny audit rows', async () => {
    const first = await createHostCode(harness.ctx, {})
    const deviceId = await seedDevice(harness)
    await approveHostCode(harness.ctx, { codeId: first.codeId, deviceId })
    const second = await createHostCode(harness.ctx, {})
    await denyHostCode(harness.ctx, { codeId: second.codeId, deviceId })

    const created = await harness.raw<{ action: string }>(
      'SELECT action FROM audit_log WHERE action = $1',
      ['host_code.create'],
    )
    expect(created).toHaveLength(2)
    expect(await harness.repos.audit.countByAction('host_code.approve')).toBe(1)
    expect(await harness.repos.audit.countByAction('host_code.deny')).toBe(1)
  })
})
