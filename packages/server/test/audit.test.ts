/**
 * Audit log: every contract §3 action is written exactly once by its use case.
 *
 * The table below is deliberately explicit — "action -> triggering function ->
 * key arguments" — so a new action or a renamed use case fails loudly.
 *
 * Known gap (documented, not fixed here): `device.register` is listed in
 * contract §3 but no domain function writes it. `redeemInvite` writes
 * `invite.redeem` and creates the device in the same step; a separate
 * `device.register` row would duplicate that event. See the dedicated test at
 * the bottom.
 */

import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto'

import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { base64UrlDecode, sha256Hex } from '../src/domain/crypto.js'
import {
  approveHostCode,
  createBinding,
  createHostCode,
  denyHostCode,
  revokeBinding,
} from '../src/domain/host-codes.js'
import {
  clearAcmeChallenge,
  deleteHost,
  recordProbe,
  reportHostAddress,
  setAcmeChallenge,
  updateHostCertificate,
} from '../src/domain/hosts.js'
import {
  generateRecoveryCodes,
  issueChallenge,
  issueSession,
  recoverDevice,
  revokeDevice,
} from '../src/domain/identity.js'
import { createInvite, redeemInvite } from '../src/domain/invites.js'
import { registerPasskey } from '../src/domain/passkeys.js'
import { createTestContext, type TestContext } from './harness.js'

let seq = 0

/** A throwaway device public key (never used to verify anything here). */
const DEVICE_JWK = { kty: 'EC', crv: 'P-256', x: 'audit-x', y: 'audit-y' }

async function seedDevice(harness: TestContext, name = 'Pixel'): Promise<string> {
  const id = randomUUID()
  await harness.repos.devices.create({ id, publicKeyJwk: DEVICE_JWK, name, platform: 'android' })
  return id
}

/** A live host with a device token the test knows in plaintext. */
async function seedHost(
  harness: TestContext,
  token = 'host-token',
): Promise<{ id: string; token: string }> {
  seq += 1
  const subdomain = `audit${seq}`
  const host = await harness.repos.hosts.create({
    id: randomUUID(),
    subdomain,
    fqdn: `${subdomain}.dsh.example.com`,
    tokenHash: sha256Hex(token),
  })
  return { id: host.id, token }
}

/** Register a device through the real invite flow. */
async function registerDevice(harness: TestContext): Promise<string> {
  const invite = await createInvite(harness.ctx, {})
  const { deviceId } = await redeemInvite(harness.ctx, {
    inviteCode: invite.inviteCode,
    deviceName: 'Pixel',
    publicKeyJwk: DEVICE_JWK,
    platform: 'android',
  })
  return deviceId
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

function u16(value: number): Uint8Array {
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff])
}

function u32(value: number): Uint8Array {
  return new Uint8Array([
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ])
}

/**
 * Build a minimal `fmt: "none"` WebAuthn registration response for a challenge.
 *
 * `none` attestation is the weakest format: it carries no attestation statement,
 * so the server only checks the RP ID hash, the flags and the credential key.
 */
function makeAttestation(ctx: TestContext, challenge: string): Record<string, unknown> {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string }
  const x = base64UrlDecode(jwk.x)!
  const y = base64UrlDecode(jwk.y)!

  // COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
  // `isoCBOR` is typed for CBOR values only; the map is valid at runtime and is
  // decoded by SimpleWebAuthn itself.
  const coseKey = isoCBOR.encode(
    new Map<number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, x],
      [-3, y],
    ]) as never,
  )
  const credentialId = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
  const rpIdHash = new Uint8Array(createHash('sha256').update(ctx.ctx.rpId).digest())
  // flags: UP | UV | AT (0x01 | 0x04 | 0x40)
  const authData = concat([
    rpIdHash,
    new Uint8Array([0x45]),
    u32(0),
    new Uint8Array(16),
    u16(credentialId.length),
    credentialId,
    coseKey,
  ])
  const attestationObject = isoCBOR.encode(
    new Map<string, unknown>([
      ['fmt', 'none'],
      ['attStmt', new Map<string, unknown>()],
      ['authData', authData],
    ]) as never,
  )
  const clientDataJSON = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.create',
      challenge,
      origin: ctx.ctx.publicUrl,
      crossOrigin: false,
    }),
  )
  return {
    id: isoBase64URL.fromBuffer(credentialId),
    rawId: isoBase64URL.fromBuffer(credentialId),
    type: 'public-key',
    clientExtensionResults: {},
    response: {
      clientDataJSON: isoBase64URL.fromBuffer(clientDataJSON),
      attestationObject: isoBase64URL.fromBuffer(attestationObject),
      transports: ['internal'],
    },
  }
}

interface AuditCase {
  /** The contract action. */
  action: string
  /** The domain function that must write it. */
  trigger: string
  /** Arguments/state the trigger needs. */
  run: (harness: TestContext) => Promise<void>
}

const CASES: AuditCase[] = [
  {
    action: 'invite.redeem',
    trigger: 'redeemInvite(inviteCode)',
    run: async (harness) => {
      await registerDevice(harness)
    },
  },
  {
    action: 'device.recover',
    trigger: 'recoverDevice(recoveryCode, publicKeyJwk)',
    run: async (harness) => {
      const deviceId = await registerDevice(harness)
      const issued = await generateRecoveryCodes(harness.ctx, { deviceId })
      await recoverDevice(harness.ctx, {
        recoveryCode: issued.codes[0]!,
        deviceName: 'Pixel 2',
        publicKeyJwk: DEVICE_JWK,
        platform: 'android',
      })
    },
  },
  {
    action: 'device.revoke',
    trigger: 'revokeDevice(deviceId)',
    run: async (harness) => {
      const deviceId = await registerDevice(harness)
      await revokeDevice(harness.ctx, { deviceId })
    },
  },
  {
    action: 'session.create',
    trigger: 'issueSession(deviceId)',
    run: async (harness) => {
      const deviceId = await registerDevice(harness)
      await issueSession(harness.ctx, { deviceId })
    },
  },
  {
    action: 'passkey.create',
    trigger: 'registerPasskey(attestation)',
    run: async (harness) => {
      const deviceId = await seedDevice(harness)
      const { challenge } = await issueChallenge(harness.ctx, { deviceId })
      await registerPasskey(harness.ctx, {
        deviceId,
        challenge,
        attestation: makeAttestation(harness, challenge),
      })
    },
  },
  {
    action: 'host_code.create',
    trigger: 'createHostCode(hostName)',
    run: async (harness) => {
      await createHostCode(harness.ctx, { hostName: 'studio' })
    },
  },
  {
    action: 'host_code.approve',
    trigger: 'approveHostCode(codeId, deviceId)',
    run: async (harness) => {
      const deviceId = await seedDevice(harness)
      const created = await createHostCode(harness.ctx, {})
      await approveHostCode(harness.ctx, { codeId: created.codeId, deviceId })
    },
  },
  {
    action: 'host_code.deny',
    trigger: 'denyHostCode(codeId, deviceId)',
    run: async (harness) => {
      const deviceId = await seedDevice(harness)
      const created = await createHostCode(harness.ctx, {})
      await denyHostCode(harness.ctx, { codeId: created.codeId, deviceId })
    },
  },
  {
    action: 'host.token_issue',
    trigger: 'approveHostCode(codeId, deviceId)',
    run: async (harness) => {
      const deviceId = await seedDevice(harness)
      const created = await createHostCode(harness.ctx, {})
      await approveHostCode(harness.ctx, { codeId: created.codeId, deviceId })
    },
  },
  {
    action: 'host.address_change',
    trigger: 'reportHostAddress(ipv6, port)',
    run: async (harness) => {
      const host = await seedHost(harness)
      await reportHostAddress(harness.ctx, {
        hostId: host.id,
        token: host.token,
        ipv6: '2a00:1450:4001:81b::200e',
        port: 8443,
      })
    },
  },
  {
    action: 'host.acme_txt_set',
    trigger: 'setAcmeChallenge(values)',
    run: async (harness) => {
      const host = await seedHost(harness)
      await setAcmeChallenge(harness.ctx, {
        hostId: host.id,
        token: host.token,
        values: ['challenge-value'],
      })
    },
  },
  {
    action: 'host.acme_txt_clear',
    trigger: 'clearAcmeChallenge()',
    run: async (harness) => {
      const host = await seedHost(harness)
      await clearAcmeChallenge(harness.ctx, { hostId: host.id, token: host.token })
    },
  },
  {
    action: 'host.cert_update',
    trigger: 'updateHostCertificate(notBefore, notAfter)',
    run: async (harness) => {
      const host = await seedHost(harness)
      await updateHostCertificate(harness.ctx, {
        hostId: host.id,
        token: host.token,
        notBefore: new Date('2026-01-01T00:00:00.000Z'),
        notAfter: new Date('2026-04-01T00:00:00.000Z'),
      })
    },
  },
  {
    action: 'host.probe',
    trigger: 'recordProbe(result)',
    run: async (harness) => {
      const host = await seedHost(harness)
      await recordProbe(harness.ctx, {
        hostId: host.id,
        token: host.token,
        result: { reachable: true },
      })
    },
  },
  {
    action: 'host.delete',
    trigger: 'deleteHost(hostId, token)',
    run: async (harness) => {
      const host = await seedHost(harness)
      await deleteHost(harness.ctx, { hostId: host.id, token: host.token })
    },
  },
  {
    action: 'binding.create',
    trigger: 'createBinding(deviceId, hostId)',
    run: async (harness) => {
      const deviceId = await seedDevice(harness)
      const host = await seedHost(harness)
      await createBinding(harness.ctx, { deviceId, hostId: host.id })
    },
  },
  {
    action: 'binding.revoke',
    trigger: 'revokeBinding(bindingId)',
    run: async (harness) => {
      const deviceId = await seedDevice(harness)
      const host = await seedHost(harness)
      const binding = await createBinding(harness.ctx, { deviceId, hostId: host.id })
      await revokeBinding(harness.ctx, { bindingId: binding.bindingId })
    },
  },
]

describe('audit log', () => {
  let harness: TestContext

  beforeEach(async () => {
    harness = await createTestContext()
  })

  afterEach(async () => {
    await harness.cleanup()
  })

  it.each(CASES.map((entry) => [entry.action, entry] as const))(
    '%s is written exactly once',
    async (_action, entry) => {
      await entry.run(harness)
      const rows = await harness.raw<{ action: string; actor_kind: string }>(
        'SELECT action, actor_kind FROM audit_log WHERE action = $1',
        [entry.action],
      )
      expect(rows).toHaveLength(1)
      expect(rows[0]!.action).toBe(entry.action)
    },
  )

  it('records the trigger function for every covered action', () => {
    // 18 contract actions minus `device.register` (no writer, see below).
    expect(CASES).toHaveLength(17)
    for (const entry of CASES) {
      expect(entry.trigger.length).toBeGreaterThan(0)
    }
  })

  it('does not write device.register (known gap: no domain function)', async () => {
    // `redeemInvite` creates the device and writes `invite.redeem` only.
    // Contract §3 lists `device.register`, so this assertion documents the gap:
    // if a writer is added, this test fails and must be updated.
    await registerDevice(harness)
    expect(await harness.repos.audit.countByAction('device.register')).toBe(0)
  })
})
