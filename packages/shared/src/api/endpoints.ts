import { z } from 'zod'
import {
  AdminHostDeleteRequestSchema,
  AdminHostListResponseSchema,
  AdminInviteCreateRequestSchema,
  AdminInviteCreateResponseSchema,
  AdminInviteDeleteRequestSchema,
  AdminInviteListResponseSchema,
} from './admin.js'
import {
  DeviceIdSchema,
  EmptyBodySchema,
  HealthResponseSchema,
  NoContentSchema,
} from './common.js'
import {
  BootstrapCiphertextResponseSchema,
  BootstrapKeysResponseSchema,
  BootstrapPublicKeyRequestSchema,
  BootstrapPutRequestSchema,
} from './bootstrap.js'
import { BindingDeleteRequestSchema, DeviceHostsResponseSchema } from './devices.js'
import {
  HostCodeApproveRequestSchema,
  HostCodeApproveResponseSchema,
  HostCodeCreateRequestSchema,
  HostCodeCreateResponseSchema,
  HostCodeDenyRequestSchema,
  HostCodeLookupRequestSchema,
  HostCodeLookupResponseSchema,
  HostCodeTokenRequestSchema,
  HostCodeTokenResponseSchema,
  HostHostCodeCreateRequestSchema,
  HostHostCodeCreateResponseSchema,
} from './host-codes.js'
import {
  AcmeChallengeClearRequestSchema,
  AcmeChallengeSetRequestSchema,
  AcmeChallengeSetResponseSchema,
  CertificateUpdateRequestSchema,
  HostAddressUpdateRequestSchema,
  HostAddressUpdateResponseSchema,
  HostBindingDeleteRequestSchema,
  HostBindingsResponseSchema,
  HostCaPemResponseSchema,
  HostDeleteRequestSchema,
  HostStatusResponseSchema,
  ProbeReportRequestSchema,
  ProbeRequestSchema,
  ProbeResponseSchema,
} from './hosts.js'
import {
  AuthChallengeRequestSchema,
  AuthChallengeResponseSchema,
  AuthDeviceRequestSchema,
  AuthDeviceResponseSchema,
  AuthRecoverRequestSchema,
  AuthRecoverResponseSchema,
  DeviceDeleteRequestSchema,
  DeviceMeResponseSchema,
  InviteRedeemRequestSchema,
  InviteRedeemResponseSchema,
  PasskeyOptionsRequestSchema,
  PasskeyOptionsResponseSchema,
  PasskeyRegisterRequestSchema,
  PasskeyRegisterResponseSchema,
  PasskeyVerifyRequestSchema,
  PasskeyVerifyResponseSchema,
  RecoveryCodesRequestSchema,
  RecoveryCodesResponseSchema,
} from './identity.js'
import { PasskeyOptionsSchema } from './webauthn.js'

/**
 * Declarative registry of every server endpoint in docs/CONTRACTS.md §2.
 *
 * The route layer may not import this (it is free to define Fastify routes however it
 * likes), but tests use it to prove that each contract endpoint has a request schema,
 * a response schema and a parse sample. Paths keep the contract's `{param}` notation.
 */

export const AUTH_KINDS = ['none', 'session', 'bearer', 'stepup', 'admin', 'bearer-or-session'] as const

export type AuthKind = (typeof AUTH_KINDS)[number]

export interface ApiRouteDescriptor {
  /** Stable identifier used by docs and tests, e.g. `hosts.address.update`. */
  readonly id: string
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE'
  readonly path: string
  readonly auth: AuthKind
  readonly request: z.ZodType
  readonly response: z.ZodType
  /** Success status codes; more than one for endpoints whose status varies. */
  readonly statuses: readonly number[]
}

export const API_ROUTES: readonly ApiRouteDescriptor[] = [
  {
    id: 'healthz',
    method: 'GET',
    path: '/v1/healthz',
    auth: 'none',
    request: EmptyBodySchema,
    response: HealthResponseSchema,
    statuses: [200],
  },

  /* §2.1 identity */
  {
    id: 'invites.redeem',
    method: 'POST',
    path: '/v1/invites/redeem',
    auth: 'none',
    request: InviteRedeemRequestSchema,
    response: InviteRedeemResponseSchema,
    statuses: [200],
  },
  {
    id: 'auth.challenge',
    method: 'POST',
    path: '/v1/auth/challenge',
    auth: 'none',
    request: AuthChallengeRequestSchema,
    response: AuthChallengeResponseSchema,
    statuses: [200],
  },
  {
    id: 'auth.device',
    method: 'POST',
    path: '/v1/auth/device',
    auth: 'none',
    request: AuthDeviceRequestSchema,
    response: AuthDeviceResponseSchema,
    statuses: [200],
  },
  {
    id: 'auth.passkey.verify',
    method: 'POST',
    path: '/v1/auth/passkey/verify',
    auth: 'none',
    request: PasskeyVerifyRequestSchema,
    response: PasskeyVerifyResponseSchema,
    statuses: [200],
  },
  {
    // §12.1: request options for a login ceremony (creation options come from
    // `POST /v1/auth/device`). The body is `{ deviceId }`; the response is an
    // envelope because `PasskeyOptionsResponseSchema` only covers creation.
    id: 'auth.passkey.options',
    method: 'POST',
    path: '/v1/auth/passkey/options',
    auth: 'none',
    request: z.object({ deviceId: DeviceIdSchema }),
    response: z.object({ passkeyOptions: PasskeyOptionsSchema }),
    statuses: [200],
  },
  {
    id: 'devices.me.passkeys.options',
    method: 'POST',
    path: '/v1/devices/me/passkeys/options',
    auth: 'session',
    request: PasskeyOptionsRequestSchema,
    response: PasskeyOptionsResponseSchema,
    statuses: [200],
  },
  {
    id: 'devices.me.passkeys.create',
    method: 'POST',
    path: '/v1/devices/me/passkeys',
    auth: 'session',
    request: PasskeyRegisterRequestSchema,
    response: PasskeyRegisterResponseSchema,
    statuses: [200],
  },
  {
    id: 'devices.me.recovery-codes',
    method: 'POST',
    path: '/v1/devices/me/recovery-codes',
    auth: 'stepup',
    request: RecoveryCodesRequestSchema,
    response: RecoveryCodesResponseSchema,
    statuses: [200],
  },
  {
    id: 'auth.recover',
    method: 'POST',
    path: '/v1/auth/recover',
    auth: 'none',
    request: AuthRecoverRequestSchema,
    response: AuthRecoverResponseSchema,
    statuses: [200],
  },
  {
    id: 'devices.me.delete',
    method: 'DELETE',
    path: '/v1/devices/me',
    auth: 'stepup',
    request: DeviceDeleteRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    id: 'devices.me.get',
    method: 'GET',
    path: '/v1/devices/me',
    auth: 'session',
    request: EmptyBodySchema,
    response: DeviceMeResponseSchema,
    statuses: [200],
  },
  {
    // §16.2: the session device registers (overwrites) its RSA-OAEP public key.
    id: 'devices.me.bootstrap-key',
    method: 'POST',
    path: '/v1/devices/me/bootstrap-key',
    auth: 'session',
    request: BootstrapPublicKeyRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },

  /* §2.2 host codes */
  {
    id: 'host-codes.create',
    method: 'POST',
    path: '/v1/host-codes',
    auth: 'none',
    request: HostCodeCreateRequestSchema,
    response: HostCodeCreateResponseSchema,
    statuses: [200],
  },
  {
    id: 'host-codes.lookup',
    method: 'POST',
    path: '/v1/host-codes/lookup',
    auth: 'session',
    request: HostCodeLookupRequestSchema,
    response: HostCodeLookupResponseSchema,
    statuses: [200],
  },
  {
    id: 'host-codes.approve',
    method: 'POST',
    path: '/v1/host-codes/{codeId}/approve',
    auth: 'session',
    request: HostCodeApproveRequestSchema,
    response: HostCodeApproveResponseSchema,
    statuses: [200],
  },
  {
    id: 'host-codes.deny',
    method: 'POST',
    path: '/v1/host-codes/{codeId}/deny',
    auth: 'session',
    request: HostCodeDenyRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    id: 'host-codes.token',
    method: 'POST',
    path: '/v1/host-codes/{codeId}/token',
    auth: 'none',
    request: HostCodeTokenRequestSchema,
    response: HostCodeTokenResponseSchema,
    statuses: [202, 200],
  },
  {
    id: 'hosts.host-codes.create',
    method: 'POST',
    path: '/v1/hosts/{id}/host-codes',
    auth: 'bearer',
    request: HostHostCodeCreateRequestSchema,
    response: HostHostCodeCreateResponseSchema,
    statuses: [200],
  },

  /* §2.3 host runtime */
  {
    id: 'hosts.address.update',
    method: 'PUT',
    path: '/v1/hosts/{id}/address',
    auth: 'bearer',
    request: HostAddressUpdateRequestSchema,
    response: HostAddressUpdateResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.status.get',
    method: 'GET',
    path: '/v1/hosts/{id}/status',
    auth: 'bearer',
    request: EmptyBodySchema,
    response: HostStatusResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.acme.set',
    method: 'PUT',
    path: '/v1/hosts/{id}/acme-challenge',
    auth: 'bearer',
    request: AcmeChallengeSetRequestSchema,
    response: AcmeChallengeSetResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.acme.clear',
    method: 'DELETE',
    path: '/v1/hosts/{id}/acme-challenge',
    auth: 'bearer',
    request: AcmeChallengeClearRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    id: 'hosts.certificate.update',
    method: 'PUT',
    path: '/v1/hosts/{id}/certificate',
    auth: 'bearer',
    request: CertificateUpdateRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  // §15.3: served as `text/plain` (PEM) so the phone can install the root CA.
  {
    id: 'hosts.ca.get',
    method: 'GET',
    path: '/v1/hosts/{id}/ca.pem',
    auth: 'session',
    request: EmptyBodySchema,
    response: HostCaPemResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.probe',
    method: 'POST',
    path: '/v1/hosts/{id}/probe',
    auth: 'bearer',
    request: ProbeRequestSchema,
    response: ProbeResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.bindings.list',
    method: 'GET',
    path: '/v1/hosts/{id}/bindings',
    auth: 'bearer',
    request: EmptyBodySchema,
    response: HostBindingsResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.bindings.delete',
    method: 'DELETE',
    path: '/v1/hosts/{id}/bindings/{bindingId}',
    auth: 'bearer',
    request: HostBindingDeleteRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    // §16.2: plugin-authenticated. The plugin reads the public keys of the
    // bound, unrevoked devices so it can encrypt a fresh launch token for each.
    id: 'hosts.bootstrap-keys.list',
    method: 'GET',
    path: '/v1/hosts/{id}/bootstrap-keys',
    auth: 'bearer',
    request: EmptyBodySchema,
    response: BootstrapKeysResponseSchema,
    statuses: [200],
  },
  {
    // §16.2: plugin-authenticated. The plugin replaces the whole ciphertext
    // batch of the host; the server never sees the plaintext token.
    id: 'hosts.bootstrap.update',
    method: 'PUT',
    path: '/v1/hosts/{id}/bootstrap',
    auth: 'bearer',
    request: BootstrapPutRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    // §16.2: session-authenticated; the phone fetches its own ciphertext.
    id: 'hosts.bootstrap.get',
    method: 'GET',
    path: '/v1/hosts/{id}/bootstrap',
    auth: 'session',
    request: EmptyBodySchema,
    response: BootstrapCiphertextResponseSchema,
    statuses: [200],
  },
  {
    id: 'hosts.probe-report',
    method: 'POST',
    path: '/v1/hosts/{hostId}/probe-report',
    auth: 'session',
    request: ProbeReportRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    id: 'hosts.delete',
    method: 'DELETE',
    path: '/v1/hosts/{id}',
    auth: 'bearer-or-session',
    request: HostDeleteRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },

  /* §2.4 phone */
  {
    id: 'devices.me.hosts',
    method: 'GET',
    path: '/v1/devices/me/hosts',
    auth: 'session',
    request: EmptyBodySchema,
    response: DeviceHostsResponseSchema,
    statuses: [200],
  },
  {
    id: 'bindings.delete',
    method: 'DELETE',
    path: '/v1/bindings/{bindingId}',
    auth: 'session',
    request: BindingDeleteRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },

  /* §2.5 admin */
  {
    id: 'admin.invites.create',
    method: 'POST',
    path: '/v1/admin/invites',
    auth: 'admin',
    request: AdminInviteCreateRequestSchema,
    response: AdminInviteCreateResponseSchema,
    statuses: [200],
  },
  {
    id: 'admin.invites.list',
    method: 'GET',
    path: '/v1/admin/invites',
    auth: 'admin',
    request: EmptyBodySchema,
    response: AdminInviteListResponseSchema,
    statuses: [200],
  },
  {
    id: 'admin.invites.delete',
    method: 'DELETE',
    path: '/v1/admin/invites/{inviteId}',
    auth: 'admin',
    request: AdminInviteDeleteRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
  {
    id: 'admin.hosts.list',
    method: 'GET',
    path: '/v1/admin/hosts',
    auth: 'admin',
    request: EmptyBodySchema,
    response: AdminHostListResponseSchema,
    statuses: [200],
  },
  {
    id: 'admin.hosts.delete',
    method: 'DELETE',
    path: '/v1/admin/hosts/{id}',
    auth: 'admin',
    request: AdminHostDeleteRequestSchema,
    response: NoContentSchema,
    statuses: [204],
  },
]

export function findApiRoute(id: string): ApiRouteDescriptor | undefined {
  return API_ROUTES.find((route) => route.id === id)
}
