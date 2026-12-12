/**
 * Identity domain: invites, challenges, device signatures, sessions, recovery.
 */

import { createSign, generateKeyPairSync, randomUUID, sign as cryptoSign } from 'node:crypto'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  consumeChallenge,
  generateRecoveryCodes,
  hasRecoveryCodes,
  isStepUp,
  issueChallenge,
  issueSession,
  markStepUp,
  recoverDevice,
  redeemInvite,
  resolveSession,
  revokeDevice,
  verifyDeviceSignature,
} from '../src/domain/index.js'
import { createInvite } from '../src/domain/invites.js'
import { sha256Hex } from '../src/domain/crypto.js'
import { DomainError } from '../src/domain/errors.js'
import { createTestContext, type TestContext } from './harness.js'

/** Generate an ES256 key pair and the matching JWK. */
function makeDeviceKey(): {
  jwk: Record<string, unknown>
  sign(challenge: string): string
  signRaw(challenge: string): string
} {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>
  jwk.alg = 'ES256'
  return {
    jwk,
    sign(challenge: string): string {
      const signer = createSign('SHA256')
      signer.update(Buffer.from(challenge, 'utf8'))
      signer.end()
      return signer.sign(privateKey).toString('base64url')
    },
    // `WebCrypto.subtle.sign` returns ECDSA as raw `r || s` (IEEE P1363), which
    // is what `packages/web/src/device-key.ts` sends from the phone.
    signRaw(challenge: string): string {
      return cryptoSign('sha256', Buffer.from(challenge, 'utf8'), {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
      }).toString('base64url')
    },
  }
}

describe('identity domain', () => {
  let harness: TestContext

  beforeEach(async () => {
    harness = await createTestContext()
  })

  afterEach(async () => {
    await harness.cleanup()
  })

  /* ---------------------------------------------------------------- */
  /* Invites                                                           */
  /* ---------------------------------------------------------------- */

  describe('invites', () => {
    it('stores only the hash of the invite code', async () => {
      const invite = await createInvite(harness.ctx, { label: 'friend' })
      const rows = await harness.raw<{ code_hash: string }>(
        'SELECT code_hash FROM invites WHERE id = $1',
        [invite.inviteId],
      )
      expect(rows).toHaveLength(1)
      expect(rows[0]!.code_hash).toBe(sha256Hex(invite.inviteCode.replace(/-/g, '')))
      expect(rows[0]!.code_hash).not.toContain(invite.inviteCode)
      expect(JSON.stringify(rows)).not.toContain(invite.inviteCode)
    })

    it('redeems an invite once and creates the device', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const result = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      expect(result.deviceId).toMatch(/^[0-9a-f-]{36}$/)
      const device = await harness.repos.devices.findById(result.deviceId)
      expect(device?.name).toBe('Pixel')
      expect(device?.platform).toBe('android')
      expect(device?.status).toBe('active')
    })

    it('rejects a second redemption of the same invite with invalid_invite', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      await expect(
        redeemInvite(harness.ctx, {
          inviteCode: invite.inviteCode,
          deviceName: 'Other',
          publicKeyJwk: key.jwk,
          platform: 'android',
        }),
      ).rejects.toMatchObject({ code: 'invalid_invite' })
      const devices = await harness.raw('SELECT id FROM devices')
      expect(devices).toHaveLength(1)
    })

    it('rejects an unknown invite code with invalid_invite', async () => {
      const key = makeDeviceKey()
      await expect(
        redeemInvite(harness.ctx, {
          inviteCode: 'AAAAA-AAAAA-AAAAA-AAAAA-AAAAA',
          deviceName: 'Pixel',
          publicKeyJwk: key.jwk,
          platform: 'android',
        }),
      ).rejects.toMatchObject({ code: 'invalid_invite' })
    })

    it('rejects an expired invite with invalid_invite', async () => {
      const invite = await createInvite(harness.ctx, { expiresInHours: 1 })
      harness.clock.advance(2 * 60 * 60 * 1000)
      const key = makeDeviceKey()
      await expect(
        redeemInvite(harness.ctx, {
          inviteCode: invite.inviteCode,
          deviceName: 'Pixel',
          publicKeyJwk: key.jwk,
          platform: 'android',
        }),
      ).rejects.toMatchObject({ code: 'invalid_invite' })
    })

    it('writes an invite.redeem audit row', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const result = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
        sourceIp: '203.0.113.9',
      })
      const rows = await harness.raw<{ action: string; actor_id: string; source_ip: string }>(
        'SELECT action, actor_id, source_ip FROM audit_log WHERE action = $1',
        ['invite.redeem'],
      )
      expect(rows).toHaveLength(1)
      expect(rows[0]!.actor_id).toBe(result.deviceId)
      expect(rows[0]!.source_ip).toBe('203.0.113.9')
    })
  })

  /* ---------------------------------------------------------------- */
  /* Challenges                                                        */
  /* ---------------------------------------------------------------- */

  describe('challenges', () => {
    async function registerDevice(): Promise<{ deviceId: string; key: ReturnType<typeof makeDeviceKey> }> {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      return { deviceId, key }
    }

    it('issues a 256-bit challenge bound to the device', async () => {
      const { deviceId } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      expect(issued.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/)
      const bytes = Buffer.from(issued.challenge, 'base64url')
      expect(bytes).toHaveLength(32)
      const row = await harness.raw<{ device_id: string }>(
        'SELECT device_id FROM challenges WHERE challenge = $1',
        [issued.challenge],
      )
      expect(row[0]!.device_id).toBe(deviceId)
    })

    it('consumes a challenge exactly once', async () => {
      const { deviceId } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      await consumeChallenge(harness.ctx, { deviceId, challenge: issued.challenge })
      await expect(
        consumeChallenge(harness.ctx, { deviceId, challenge: issued.challenge }),
      ).rejects.toMatchObject({ code: 'expired' })
      const rows = await harness.raw<{ used_at: unknown }>(
        'SELECT used_at FROM challenges WHERE challenge = $1',
        [issued.challenge],
      )
      expect(rows[0]!.used_at).not.toBeNull()
    })

    it('rejects an expired challenge', async () => {
      const { deviceId } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      harness.clock.advance(5 * 60 * 1000 + 1000)
      await expect(
        consumeChallenge(harness.ctx, { deviceId, challenge: issued.challenge }),
      ).rejects.toMatchObject({ code: 'expired' })
    })

    it('rejects a challenge issued for another device', async () => {
      const first = await registerDevice()
      const second = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId: first.deviceId })
      await expect(
        consumeChallenge(harness.ctx, { deviceId: second.deviceId, challenge: issued.challenge }),
      ).rejects.toMatchObject({ code: 'expired' })
    })
  })

  /* ---------------------------------------------------------------- */
  /* Device signature                                                  */
  /* ---------------------------------------------------------------- */

  describe('device signature', () => {
    async function registerDevice(): Promise<{ deviceId: string; key: ReturnType<typeof makeDeviceKey> }> {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      return { deviceId, key }
    }

    it('accepts a valid ES256 signature over the challenge bytes', async () => {
      const { deviceId, key } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      await expect(
        verifyDeviceSignature(harness.ctx, {
          deviceId,
          challenge: issued.challenge,
          signature: key.sign(issued.challenge),
        }),
      ).resolves.toBeUndefined()
    })

    it('accepts the raw 64-byte r||s signature the phone WebCrypto signer produces', async () => {
      const { deviceId, key } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      const raw = key.signRaw(issued.challenge)
      expect(Buffer.from(raw, 'base64url')).toHaveLength(64)
      await expect(
        verifyDeviceSignature(harness.ctx, {
          deviceId,
          challenge: issued.challenge,
          signature: raw,
        }),
      ).resolves.toBeUndefined()
    })

    it('rejects a signature made over a different challenge', async () => {
      const { deviceId, key } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      await expect(
        verifyDeviceSignature(harness.ctx, {
          deviceId,
          challenge: issued.challenge,
          signature: key.sign('some-other-challenge'),
        }),
      ).rejects.toMatchObject({ code: 'invalid_signature' })
    })

    it('rejects a malformed signature', async () => {
      const { deviceId } = await registerDevice()
      const issued = await issueChallenge(harness.ctx, { deviceId })
      await expect(
        verifyDeviceSignature(harness.ctx, {
          deviceId,
          challenge: issued.challenge,
          signature: 'not-base64url!!',
        }),
      ).rejects.toMatchObject({ code: 'invalid_signature' })
    })
  })

  /* ---------------------------------------------------------------- */
  /* Sessions                                                          */
  /* ---------------------------------------------------------------- */

  describe('sessions', () => {
    it('stores only the hash of the session token', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      const session = await issueSession(harness.ctx, { deviceId })
      const rows = await harness.raw<{ token_hash: string }>(
        'SELECT token_hash FROM sessions WHERE id = $1',
        [session.sessionId],
      )
      expect(rows[0]!.token_hash).toBe(sha256Hex(session.token))
      expect(rows[0]!.token_hash).not.toContain(session.token)
    })

    it('resolves a session by its plaintext token', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      const session = await issueSession(harness.ctx, { deviceId })
      const resolved = await resolveSession(harness.ctx, { token: session.token })
      expect(resolved?.deviceId).toBe(deviceId)
    })

    it('does not resolve an expired session', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      const session = await issueSession(harness.ctx, { deviceId })
      harness.clock.advance(7 * 24 * 60 * 60 * 1000 + 1000)
      expect(await resolveSession(harness.ctx, { token: session.token })).toBeNull()
    })

    it('does not resolve an unknown token', async () => {
      expect(await resolveSession(harness.ctx, { token: 'nope' })).toBeNull()
    })

    it('grants step-up for five minutes only', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      const session = await issueSession(harness.ctx, { deviceId })
      expect(await isStepUp(harness.ctx, { sessionId: session.sessionId })).toBe(false)
      await markStepUp(harness.ctx, { sessionId: session.sessionId })
      expect(await isStepUp(harness.ctx, { sessionId: session.sessionId })).toBe(true)
      harness.clock.advance(4 * 60 * 1000)
      expect(await isStepUp(harness.ctx, { sessionId: session.sessionId })).toBe(true)
      harness.clock.advance(60 * 1000 + 1)
      expect(await isStepUp(harness.ctx, { sessionId: session.sessionId })).toBe(false)
    })

    it('writes a session.create audit row', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      await issueSession(harness.ctx, { deviceId })
      const rows = await harness.raw('SELECT * FROM audit_log WHERE action = $1', ['session.create'])
      expect(rows).toHaveLength(1)
    })
  })

  /* ---------------------------------------------------------------- */
  /* Recovery codes                                                    */
  /* ---------------------------------------------------------------- */

  describe('recovery codes', () => {
    async function registerDevice(): Promise<{ deviceId: string; key: ReturnType<typeof makeDeviceKey> }> {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      return { deviceId, key }
    }

    it('generates ten codes and stores only their hashes', async () => {
      const { deviceId } = await registerDevice()
      const issued = await generateRecoveryCodes(harness.ctx, { deviceId })
      expect(issued.codes).toHaveLength(10)
      const rows = await harness.raw<{ code_hash: string }>(
        'SELECT code_hash FROM recovery_codes WHERE device_id = $1',
        [deviceId],
      )
      expect(rows).toHaveLength(10)
      for (const code of issued.codes) {
        expect(rows.some((row) => row.code_hash === sha256Hex(code))).toBe(true)
        expect(JSON.stringify(rows)).not.toContain(code)
      }
    })

    it('consumes a recovery code once, rotates the key and keeps the bindings', async () => {
      const { deviceId } = await registerDevice()
      const issued = await generateRecoveryCodes(harness.ctx, { deviceId })
      const session = await issueSession(harness.ctx, { deviceId })
      // A binding that must survive the recovery. The host row must exist: the
      // bindings table has a foreign key on `host_id`.
      const host = await harness.repos.hosts.create({
        id: randomUUID(),
        subdomain: 'keepme',
        fqdn: 'keepme.dsh.example.com',
        tokenHash: sha256Hex(randomUUID()),
      })
      await harness.repos.bindings.create({
        id: randomUUID(),
        deviceId,
        hostId: host.id,
      })

      const newKey = makeDeviceKey()
      const recovered = await recoverDevice(harness.ctx, {
        recoveryCode: issued.codes[0]!,
        deviceName: 'Pixel 2',
        publicKeyJwk: newKey.jwk,
        platform: 'android',
      })
      expect(recovered.deviceId).toBe(deviceId)

      // The old public key is gone, the new one is stored.
      const device = await harness.repos.devices.findById(deviceId)
      expect(device?.publicKeyJwk).toMatchObject({ x: newKey.jwk.x })

      // All sessions are revoked.
      expect(await resolveSession(harness.ctx, { token: session.token })).toBeNull()

      // The binding survives.
      const bindings = await harness.raw('SELECT * FROM bindings WHERE device_id = $1', [deviceId])
      expect(bindings).toHaveLength(1)
      expect((bindings[0] as { revoked_at: unknown }).revoked_at).toBeNull()

      // The code cannot be used twice.
      await expect(
        recoverDevice(harness.ctx, {
          recoveryCode: issued.codes[0]!,
          deviceName: 'Pixel 3',
          publicKeyJwk: newKey.jwk,
          platform: 'android',
        }),
      ).rejects.toMatchObject({ code: 'unauthorized' })

      // Audit row.
      const audit = await harness.raw('SELECT * FROM audit_log WHERE action = $1', ['device.recover'])
      expect(audit).toHaveLength(1)
    })

    it('reports whether the device still has recovery codes', async () => {
      const { deviceId } = await registerDevice()
      expect(await hasRecoveryCodes(harness.ctx, { deviceId })).toBe(false)
      await generateRecoveryCodes(harness.ctx, { deviceId })
      expect(await hasRecoveryCodes(harness.ctx, { deviceId })).toBe(true)
    })
  })

  /* ---------------------------------------------------------------- */
  /* Device revocation                                                 */
  /* ---------------------------------------------------------------- */

  describe('device revocation', () => {
    it('revokes the device, its sessions and its bindings', async () => {
      const invite = await createInvite(harness.ctx, {})
      const key = makeDeviceKey()
      const { deviceId } = await redeemInvite(harness.ctx, {
        inviteCode: invite.inviteCode,
        deviceName: 'Pixel',
        publicKeyJwk: key.jwk,
        platform: 'android',
      })
      const session = await issueSession(harness.ctx, { deviceId })
      const hostId = randomUUID()
      await harness.repos.hosts.create({
        id: hostId,
        subdomain: 'abc234',
        fqdn: 'abc234.dsh.example.com',
        tokenHash: sha256Hex('host-token'),
      })
      await harness.repos.bindings.create({ id: randomUUID(), deviceId, hostId })

      await revokeDevice(harness.ctx, { deviceId })

      const device = await harness.repos.devices.findById(deviceId)
      expect(device?.status).toBe('revoked')
      expect(await resolveSession(harness.ctx, { token: session.token })).toBeNull()
      const bindings = await harness.raw<{ revoked_at: unknown }>(
        'SELECT revoked_at FROM bindings WHERE device_id = $1',
        [deviceId],
      )
      expect(bindings[0]!.revoked_at).not.toBeNull()
      const audit = await harness.raw('SELECT * FROM audit_log WHERE action = $1', ['device.revoke'])
      expect(audit).toHaveLength(1)
    })

    it('throws a DomainError for an unknown device', async () => {
      await expect(revokeDevice(harness.ctx, { deviceId: randomUUID() })).rejects.toBeInstanceOf(
        DomainError,
      )
    })
  })
})
