/**
 * Passkeys — domain rules.
 *
 * Contract §2.1: a device holds one or more WebAuthn credentials. Registration
 * binds a credential to a `deviceId`; an assertion proves possession and marks
 * the session as stepped up.
 *
 * `@simplewebauthn/server` is used for the WebAuthn cryptography only; the
 * domain owns the storage and the policy (counter monotonicity, rpID, origin).
 */

import { randomUUID } from 'node:crypto'

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'

import type { DomainContext } from './context.js'
import { DomainError } from './errors.js'

/** Registration options for a device that has no Passkey yet. */
export interface PasskeyCreationOptions {
  options: Record<string, unknown>
}

/** Request options for a device that already has a Passkey. */
export interface PasskeyRequestOptions {
  options: Record<string, unknown>
}

/** Build the WebAuthn creation options for a device. */
export async function buildPasskeyCreationOptions(
  ctx: DomainContext,
  input: { deviceId: string },
): Promise<PasskeyCreationOptions> {
  const device = await ctx.repos.devices.findById(input.deviceId)
  if (!device || device.status !== 'active') {
    throw new DomainError('not_found', 'device not found')
  }
  const existing = await ctx.repos.passkeys.listByDevice(input.deviceId)
  const options = await generateRegistrationOptions({
    rpName: ctx.rpName,
    rpID: ctx.rpId,
    userID: Buffer.from(input.deviceId, 'utf8'),
    userName: device.platform,
    userDisplayName: device.name,
    attestationType: 'none',
    excludeCredentials: existing.map((passkey) => ({
      id: passkey.credentialId,
      type: 'public-key',
      transports: passkey.transports as never,
    })),
    authenticatorSelection: {
      residentKey: 'required',
      userVerification: 'required',
    },
  })
  return { options: options as unknown as Record<string, unknown> }
}

/**
 * Build the WebAuthn request options for a device.
 *
 * A device without a Passkey has nothing to authenticate with, so the caller
 * must use the creation options instead.
 */
export async function buildPasskeyRequestOptions(
  ctx: DomainContext,
  input: { deviceId: string },
): Promise<PasskeyRequestOptions> {
  const existing = await ctx.repos.passkeys.listByDevice(input.deviceId)
  if (existing.length === 0) {
    throw new DomainError('conflict', 'device has no passkey yet')
  }
  const options = await generateAuthenticationOptions({
    rpID: ctx.rpId,
    allowCredentials: existing.map((passkey) => ({
      id: passkey.credentialId,
      type: 'public-key',
      transports: passkey.transports as never,
    })),
    userVerification: 'required',
  })
  return { options: options as unknown as Record<string, unknown> }
}

/**
 * Verify an attestation and store the credential against the device.
 *
 * The challenge must have been issued for this device and is consumed exactly
 * once, like every other challenge.
 */
export async function registerPasskey(
  ctx: DomainContext,
  input: {
    deviceId: string
    challenge: string
    attestation: Record<string, unknown>
    sourceIp?: string | null
  },
): Promise<{ passkeyId: string }> {
  const device = await ctx.repos.devices.findById(input.deviceId)
  if (!device || device.status !== 'active') {
    throw new DomainError('not_found', 'device not found')
  }
  const challengeRow = await ctx.repos.challenges.consume(
    input.challenge,
    new Date(ctx.clock.now()),
  )
  if (!challengeRow || challengeRow.deviceId !== input.deviceId) {
    throw new DomainError('expired', 'challenge is invalid, expired or already used')
  }

  let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>
  try {
    verification = await verifyRegistrationResponse({
      response: input.attestation as never,
      expectedChallenge: input.challenge,
      expectedOrigin: ctx.publicUrl,
      expectedRPID: ctx.rpId,
      requireUserVerification: true,
    })
  } catch (error) {
    throw new DomainError('invalid_signature', 'attestation could not be verified', {
      cause: error,
    })
  }
  if (!verification.verified || !verification.registrationInfo) {
    throw new DomainError('invalid_signature', 'attestation could not be verified')
  }

  const info = verification.registrationInfo
  const passkeyId = randomUUID()
  await ctx.repos.passkeys.create({
    id: passkeyId,
    deviceId: input.deviceId,
    credentialId: info.credential.id,
    publicKey: new Uint8Array(info.credential.publicKey as Uint8Array),
    counter: info.credential.counter,
    transports: (info.credential.transports ?? []) as string[],
  })
  await ctx.repos.audit.write({
    actorKind: 'device',
    actorId: input.deviceId,
    action: 'passkey.create',
    detail: { passkeyId, credentialId: info.credential.id },
    sourceIp: input.sourceIp ?? null,
  })
  return { passkeyId }
}

/**
 * Verify an assertion.
 *
 * The signature counter must move forward: a counter that stays the same or goes
 * backwards indicates a cloned authenticator and the assertion is rejected.
 */
export async function verifyPasskeyAssertion(
  ctx: DomainContext,
  input: {
    deviceId: string
    challenge: string
    assertion: Record<string, unknown>
    sourceIp?: string | null
  },
): Promise<{ credentialId: string }> {
  const device = await ctx.repos.devices.findById(input.deviceId)
  if (!device || device.status !== 'active') {
    throw new DomainError('not_found', 'device not found')
  }
  const challengeRow = await ctx.repos.challenges.consume(
    input.challenge,
    new Date(ctx.clock.now()),
  )
  if (!challengeRow || challengeRow.deviceId !== input.deviceId) {
    throw new DomainError('expired', 'challenge is invalid, expired or already used')
  }

  const assertion = input.assertion as { id?: unknown }
  const credentialId = typeof assertion.id === 'string' ? assertion.id : ''
  const passkey = await ctx.repos.passkeys.findByCredentialId(credentialId)
  if (!passkey || passkey.deviceId !== input.deviceId) {
    throw new DomainError('invalid_signature', 'credential is not registered for this device')
  }

  let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>
  try {
    verification = await verifyAuthenticationResponse({
      response: input.assertion as never,
      expectedChallenge: input.challenge,
      expectedOrigin: ctx.publicUrl,
      expectedRPID: ctx.rpId,
      credential: {
        id: passkey.credentialId,
        publicKey: new Uint8Array(passkey.publicKey),
        counter: passkey.counter,
        transports: passkey.transports as never,
      },
      requireUserVerification: true,
    })
  } catch (error) {
    throw new DomainError('invalid_signature', 'assertion could not be verified', {
      cause: error,
    })
  }
  if (!verification.verified) {
    throw new DomainError('invalid_signature', 'assertion could not be verified')
  }

  const newCounter = verification.authenticationInfo.newCounter
  if (newCounter <= passkey.counter) {
    throw new DomainError('invalid_signature', 'signature counter did not advance')
  }
  const advanced = await ctx.repos.passkeys.updateCounter(passkey.id, newCounter)
  if (!advanced) {
    throw new DomainError('invalid_signature', 'signature counter did not advance')
  }
  return { credentialId: passkey.credentialId }
}
