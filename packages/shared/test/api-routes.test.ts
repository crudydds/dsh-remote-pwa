import { describe, expect, it } from 'vitest'
import {
  API_ROUTES,
  ApiErrorSchema,
  AuthDeviceResponseSchema,
  CertificateUpdateRequestSchema,
  ERROR_CODES,
  EmptyBodySchema,
  ErrorCodeSchema,
  HostAddressUpdateRequestSchema,
  HostCodeTokenResponseSchema,
  NoContentSchema,
  PasskeyVerifyRequestSchema,
  PortSchema,
  findApiRoute,
} from '../src/index.ts'

const UID = '00000000-0000-4000-8000-000000000001'
const UID2 = '00000000-0000-4000-8000-000000000002'
const WHEN = '2026-12-10T12:00:00Z'
const LATER = '2027-12-10T12:00:00Z'
const SUBDOMAIN = 'ab3k7m'
const FQDN = 'ab3k7m.dsh.example.com'
const HOST_CODE = 'AB3K7MNP'
const INVITE_CODE = 'AB3K7MNPAB3K7MNPAB3K7MNPAB'
const SECRET = 'secret-value'
const VERIFY_URI = 'https://api.example.com/app/bind?code=AB3K7MNP'
/** §16.1: base64url RSA-OAEP-256 / 2048 SPKI (the schema only bounds its length). */
const PUBLIC_KEY_SPKI_B64URL = `A${'B'.repeat(100)}`
/** §16.1: base64url RSA-OAEP-256 ciphertext (256 bytes, schema only bounds its length). */
const CIPHERTEXT_B64URL = `C${'D'.repeat(100)}`

const PUBLIC_KEY_JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  alg: 'ES256',
}

const CREATION_OPTIONS = {
  challenge: 'challenge-value',
  rp: { id: 'api.example.com', name: 'dsh-link' },
  user: { id: UID, name: 'device', displayName: 'Pixel' },
  pubKeyCredParams: [
    { type: 'public-key', alg: -7 },
    { type: 'public-key', alg: -257 },
  ],
  timeout: 60_000,
  authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  attestation: 'none',
}

const ATTESTATION = {
  id: 'credential-id',
  rawId: 'credential-id',
  type: 'public-key',
  response: {
    clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
    attestationObject: 'o2NmbXRkbm9uZQ',
    transports: ['internal'],
  },
  clientExtensionResults: {},
}

const ASSERTION = {
  id: 'credential-id',
  rawId: 'credential-id',
  type: 'public-key',
  response: {
    clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0',
    authenticatorData: 'SZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2MFAAAAAA',
    signature: 'MEUCIQD',
    userHandle: UID,
  },
  clientExtensionResults: {},
}

const PROBE = {
  status: 'reachable',
  latencyMs: 42,
  checkedAt: WHEN,
  source: 'phone',
}

const HOST_STATUS = {
  hostId: UID,
  subdomain: SUBDOMAIN,
  fqdn: FQDN,
  ipv6: '2001:4860:4860::8888',
  port: 3080,
  lastSeenAt: WHEN,
  certNotBefore: WHEN,
  certNotAfter: LATER,
  probe: PROBE,
  bindings: 1,
}

/**
 * One parse sample per contract endpoint, keyed by `API_ROUTES[].id`.
 * `undefined` responses belong to the 204 endpoints.
 */
const SAMPLES: Record<string, { request: unknown; response: unknown }> = {
  healthz: { request: {}, response: { ok: true, version: '0.1.0' } },

  'invites.redeem': {
    request: {
      inviteCode: INVITE_CODE,
      deviceName: 'Pixel 9',
      publicKeyJwk: PUBLIC_KEY_JWK,
      platform: 'android',
    },
    response: { deviceId: UID, challenge: 'challenge-value', expiresAt: WHEN },
  },
  'auth.challenge': {
    request: { deviceId: UID },
    response: { challenge: 'challenge-value', expiresAt: WHEN },
  },
  'auth.device': {
    request: { deviceId: UID, challenge: 'challenge-value', signature: 'base64url-signature' },
    response: { passkeyRequired: true, passkeyOptions: CREATION_OPTIONS },
  },
  'auth.passkey.verify': {
    request: { deviceId: UID, challenge: 'challenge-value', attestation: ATTESTATION },
    response: { sessionExpiresAt: WHEN },
  },
  // §12.1: login request options, the only envelope-shaped passkey response.
  'auth.passkey.options': {
    request: { deviceId: UID },
    response: { passkeyOptions: { challenge: 'challenge-value', rpId: 'api.example.com' } },
  },
  'devices.me.passkeys.options': { request: {}, response: CREATION_OPTIONS },
  'devices.me.passkeys.create': {
    request: { attestation: ATTESTATION },
    response: { passkeyId: UID2 },
  },
  'devices.me.recovery-codes': {
    request: {},
    response: { codes: ['ABCD-EFGH-IJKL', 'MNOP-QRST-UVWX'] },
  },
  'auth.recover': {
    request: {
      recoveryCode: 'ABCD-EFGH-IJKL',
      deviceName: 'Pixel 9',
      publicKeyJwk: PUBLIC_KEY_JWK,
      platform: 'android',
    },
    response: { deviceId: UID, challenge: 'challenge-value', expiresAt: WHEN },
  },
  'devices.me.delete': { request: {}, response: undefined },
  'devices.me.get': {
    request: {},
    response: {
      deviceId: UID,
      name: 'Pixel 9',
      platform: 'android',
      passkeys: 1,
      hasRecoveryCodes: true,
    },
  },
  // §16.2: the phone registers its RSA-OAEP public key.
  'devices.me.bootstrap-key': {
    request: { publicKeySpkiB64url: PUBLIC_KEY_SPKI_B64URL },
    response: undefined,
  },

  'host-codes.create': {
    request: { hostName: 'Desktop', clientVersion: '0.2.3-alpha.4' },
    response: {
      codeId: UID,
      hostSecret: SECRET,
      hostCode: HOST_CODE,
      verificationUri: VERIFY_URI,
      expiresAt: WHEN,
      pollIntervalMs: 2000,
    },
  },
  'host-codes.lookup': {
    request: { hostCode: HOST_CODE },
    response: { codeId: UID, hostName: 'Desktop', expiresAt: WHEN, status: 'pending' },
  },
  'host-codes.approve': {
    request: {},
    response: { hostId: UID, subdomain: SUBDOMAIN, fqdn: FQDN },
  },
  'host-codes.deny': { request: {}, response: undefined },
  'host-codes.token': {
    request: { hostSecret: SECRET },
    response: { hostId: UID, subdomain: SUBDOMAIN, fqdn: FQDN, deviceToken: SECRET },
  },
  'hosts.host-codes.create': {
    request: {},
    response: { codeId: UID, hostCode: HOST_CODE, verificationUri: VERIFY_URI, expiresAt: WHEN },
  },

  'hosts.address.update': {
    request: { ipv6: '2001:4860:4860::8888', port: 3080 },
    response: { changed: true, fqdn: FQDN, ttl: 60, dnsUpdatedAt: WHEN },
  },
  'hosts.status.get': { request: {}, response: HOST_STATUS },
  'hosts.acme.set': {
    request: { values: ['txt-value-1', 'txt-value-2'] },
    response: { visible: true, nameservers: ['ns1.example.com', 'ns2.example.com'] },
  },
  'hosts.acme.clear': { request: {}, response: undefined },
  'hosts.certificate.update': {
    request: { notBefore: WHEN, notAfter: LATER },
    response: undefined,
  },
  'hosts.ca.get': {
    request: {},
    response: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
  },
  'hosts.probe': { request: {}, response: PROBE },
  'hosts.bindings.list': {
    request: {},
    response: {
      bindings: [
        { bindingId: UID2, deviceName: 'Pixel 9', platform: 'android', boundAt: WHEN },
      ],
    },
  },
  'hosts.bindings.delete': { request: {}, response: undefined },
  // §16.2: the plugin reads the public keys of the bound devices.
  'hosts.bootstrap-keys.list': {
    request: {},
    response: { keys: [{ deviceId: UID, publicKeySpkiB64url: PUBLIC_KEY_SPKI_B64URL }] },
  },
  // §16.2: the plugin uploads the encrypted launch tokens.
  'hosts.bootstrap.update': {
    request: { items: [{ deviceId: UID, ciphertextB64url: CIPHERTEXT_B64URL }] },
    response: undefined,
  },
  // §16.2: the phone fetches its own ciphertext.
  'hosts.bootstrap.get': {
    request: {},
    response: { ciphertextB64url: CIPHERTEXT_B64URL, updatedAt: WHEN },
  },
  'hosts.probe-report': { request: { reachable: true, latencyMs: 35 }, response: undefined },
  'hosts.delete': { request: {}, response: undefined },

  'devices.me.hosts': {
    request: {},
    response: {
      hosts: [
        {
          hostId: UID,
          fqdn: FQDN,
          ipv6: '2001:4860:4860::8888',
          port: 3080,
          hasCa: true,
          online: true,
          lastSeenAt: WHEN,
          certNotAfter: LATER,
          probe: PROBE,
        },
      ],
    },
  },
  'bindings.delete': { request: {}, response: undefined },

  'admin.invites.create': {
    request: { label: 'team', expiresInHours: 24 },
    response: { inviteId: UID, inviteCode: INVITE_CODE, expiresAt: WHEN },
  },
  'admin.invites.list': {
    request: {},
    response: {
      invites: [
        {
          inviteId: UID,
          label: null,
          status: 'active',
          expiresAt: WHEN,
          usedAt: null,
          usedByDevice: null,
        },
      ],
    },
  },
  'admin.invites.delete': { request: {}, response: undefined },
  'admin.hosts.list': { request: {}, response: { hosts: [HOST_STATUS] } },
  'admin.hosts.delete': { request: {}, response: undefined },
}

describe('API_ROUTES registry', () => {
  it('covers every contract §2 endpoint', () => {
    expect(API_ROUTES).toHaveLength(40)
  })

  it('has unique ids and unique method/path pairs', () => {
    expect(new Set(API_ROUTES.map((route) => route.id)).size).toBe(API_ROUTES.length)
    const endpoints = API_ROUTES.map((route) => `${route.method} ${route.path}`)
    expect(new Set(endpoints).size).toBe(endpoints.length)
  })

  it('declares a request schema, a response schema and success statuses', () => {
    for (const route of API_ROUTES) {
      expect(route.request, route.id).toBeDefined()
      expect(route.response, route.id).toBeDefined()
      expect(route.statuses.length, route.id).toBeGreaterThan(0)
      expect(route.path.startsWith('/v1/'), route.id).toBe(true)
    }
  })

  it('keeps the contract auth kinds', () => {
    const kinds = new Set(API_ROUTES.map((route) => route.auth))
    expect([...kinds].sort()).toEqual(
      ['admin', 'bearer', 'bearer-or-session', 'none', 'session', 'stepup'].sort(),
    )
  })

  it('has a parse sample for every endpoint', () => {
    expect(Object.keys(SAMPLES).sort()).toEqual(API_ROUTES.map((route) => route.id).sort())
  })

  it.each(API_ROUTES.map((route) => [route.id, route] as const))(
    'parses request and response samples for %s',
    (id, route) => {
      const sample = SAMPLES[id]
      expect(sample, `missing sample for ${id}`).toBeDefined()
      expect(() => route.request.parse(sample!.request)).not.toThrow()
      expect(() => route.response.parse(sample!.response)).not.toThrow()
    },
  )

  it('finds routes by id', () => {
    expect(findApiRoute('hosts.address.update')?.method).toBe('PUT')
    expect(findApiRoute('nope')).toBeUndefined()
  })
})

describe('endpoint-specific validation', () => {
  it('accepts the pending and the claimed host-code token responses', () => {
    expect(HostCodeTokenResponseSchema.parse({ status: 'pending' })).toEqual({ status: 'pending' })
    expect(
      HostCodeTokenResponseSchema.parse({
        hostId: UID,
        subdomain: SUBDOMAIN,
        fqdn: FQDN,
        deviceToken: SECRET,
      }),
    ).toMatchObject({ hostId: UID })
    expect(() => HostCodeTokenResponseSchema.parse({ status: 'unknown' })).toThrow()
  })

  it('accepts both passkey verify variants', () => {
    expect(
      PasskeyVerifyRequestSchema.parse({
        deviceId: UID,
        challenge: 'challenge-value',
        attestation: ATTESTATION,
      }),
    ).toMatchObject({ deviceId: UID })
    expect(
      PasskeyVerifyRequestSchema.parse({
        deviceId: UID,
        challenge: 'challenge-value',
        assertion: ASSERTION,
      }),
    ).toMatchObject({ deviceId: UID })
    expect(() =>
      PasskeyVerifyRequestSchema.parse({ deviceId: UID, challenge: 'challenge-value' }),
    ).toThrow()
  })

  it('accepts request (assertion) options for passkeyOptions', () => {
    const parsed = AuthDeviceResponseSchema.parse({
      passkeyRequired: true,
      passkeyOptions: {
        challenge: 'challenge-value',
        rpId: 'api.example.com',
        allowCredentials: [{ id: 'credential-id', type: 'public-key' }],
        userVerification: 'required',
      },
    })
    expect(parsed.passkeyOptions).toMatchObject({ rpId: 'api.example.com' })
  })

  it.each([
    'fd00::1',
    'fe80::1',
    '::1',
    'ff02::1',
    '::',
    '2001:db8::1',
    '::ffff:192.0.2.1',
    '192.0.2.1',
    'not-an-address',
  ])('rejects non-publishable address %j', (ipv6) => {
    expect(() => HostAddressUpdateRequestSchema.parse({ ipv6, port: 3080 })).toThrow()
  })

  it('accepts a global unicast address', () => {
    expect(
      HostAddressUpdateRequestSchema.parse({ ipv6: '2001:4860:4860::8888', port: 3080 }),
    ).toEqual({ ipv6: '2001:4860:4860::8888', port: 3080 })
  })

  it('validates ports', () => {
    expect(PortSchema.parse(3080)).toBe(3080)
    for (const port of [0, 65_536, 1.5, -1]) expect(() => PortSchema.parse(port)).toThrow()
  })

  it('rejects a certificate whose notAfter is not after notBefore', () => {
    expect(() =>
      CertificateUpdateRequestSchema.parse({ notBefore: LATER, notAfter: WHEN }),
    ).toThrow()
    expect(() =>
      CertificateUpdateRequestSchema.parse({ notBefore: WHEN, notAfter: WHEN }),
    ).toThrow()
  })

  it('treats empty bodies and 204 responses as empty', () => {
    expect(EmptyBodySchema.parse({})).toEqual({})
    expect(NoContentSchema.parse(undefined)).toBeUndefined()
  })
})

describe('error contract', () => {
  it('exposes the eleven contract error codes', () => {
    expect(ERROR_CODES).toHaveLength(11)
    for (const code of ERROR_CODES) expect(ErrorCodeSchema.parse(code)).toBe(code)
  })

  it('parses the error envelope with optional details', () => {
    expect(ApiErrorSchema.parse({ error: { code: 'not_found', message: 'missing' } })).toEqual({
      error: { code: 'not_found', message: 'missing' },
    })
    expect(
      ApiErrorSchema.parse({
        error: { code: 'invalid_request', message: 'bad field', details: { field: 'ipv6' } },
      }).error.details,
    ).toEqual({ field: 'ipv6' })
  })

  it('rejects unknown error codes', () => {
    expect(() => ApiErrorSchema.parse({ error: { code: 'teapot', message: 'nope' } })).toThrow()
  })
})
