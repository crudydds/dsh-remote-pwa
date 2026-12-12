import { describe, expect, it } from 'vitest'
import {
  DEGRADATION_REASONS,
  PLUGIN_STATES,
  READY_PLUGIN_STATES,
  canTransitionPluginState,
  pluginStateTransitions,
  DegradationReasonSchema,
  PluginStateSchema,
  PluginConfigSchema,
  DEFAULT_ADDRESS_POLL_SEC,
  DEFAULT_INTERFACE,
  DEFAULT_PORT,
  DEFAULT_RENEW_BEFORE_DAYS,
  DEFAULT_CERT_MODE,
} from '../src/index.ts'

describe('plugin state machine (§5)', () => {
  it('declares the contract states in order', () => {
    expect(PLUGIN_STATES).toEqual([
      'unbound',
      'awaiting_approval',
      'bound',
      'issuing_cert',
      'ready',
    ])
    for (const state of PLUGIN_STATES) expect(PluginStateSchema.parse(state)).toBe(state)
  })

  it('declares the contract degradation reasons', () => {
    expect(DEGRADATION_REASONS).toEqual([
      'no_ipv6',
      'dns_error',
      'acme_error',
      'ca_error',
      'server_unreachable',
      'config_error',
      'revoked',
    ])
    // §15.4: the local private CA has its own reason, next to the ACME one.
    expect(DEGRADATION_REASONS).toContain('ca_error')
    for (const reason of DEGRADATION_REASONS) {
      expect(DegradationReasonSchema.parse(reason)).toBe(reason)
    }
  })

  it('walks the documented happy path', () => {
    const path = ['unbound', 'awaiting_approval', 'bound', 'issuing_cert', 'ready'] as const
    for (let i = 0; i < path.length - 1; i += 1) {
      expect(canTransitionPluginState(path[i]!, path[i + 1]!)).toBe(true)
    }
  })

  it.each([
    ['unbound', 'ready'],
    ['unbound', 'bound'],
    ['awaiting_approval', 'issuing_cert'],
    ['bound', 'ready'],
    ['ready', 'bound'],
    ['unbound', 'unbound'],
  ] as const)('rejects %s -> %s', (from, to) => {
    expect(canTransitionPluginState(from, to)).toBe(false)
  })

  it('allows returning to unbound when the host is revoked', () => {
    for (const from of ['awaiting_approval', 'bound', 'issuing_cert', 'ready'] as const) {
      expect(canTransitionPluginState(from, 'unbound')).toBe(true)
    }
  })

  it('treats bound, issuing_cert and ready as ready-to-run', () => {
    expect(READY_PLUGIN_STATES).toEqual(['bound', 'issuing_cert', 'ready'])
  })

  it('exposes the transitions of a state', () => {
    expect(pluginStateTransitions('unbound')).toEqual(['awaiting_approval'])
    expect(pluginStateTransitions('ready')).toEqual(['issuing_cert', 'unbound'])
  })
})

describe('plugin config (§6)', () => {
  it('fills in the documented defaults', () => {
    expect(PluginConfigSchema.parse({ server: 'https://api.example.com' })).toEqual({
      server: 'https://api.example.com',
      port: DEFAULT_PORT,
      interface: DEFAULT_INTERFACE,
      addressPollSec: DEFAULT_ADDRESS_POLL_SEC,
      renewBeforeDays: DEFAULT_RENEW_BEFORE_DAYS,
      certMode: DEFAULT_CERT_MODE,
    })
    expect(DEFAULT_PORT).toBe(3080)
    expect(DEFAULT_INTERFACE).toBe('auto')
    expect(DEFAULT_ADDRESS_POLL_SEC).toBe(60)
    expect(DEFAULT_RENEW_BEFORE_DAYS).toBe(30)
    // §15: local-CA signing is the default; `acme` is opt-in.
    expect(DEFAULT_CERT_MODE).toBe('local-ca')
  })

  it('accepts an explicit interface and overrides', () => {
    expect(
      PluginConfigSchema.parse({
        server: 'https://api.example.com',
        port: 8443,
        interface: 'en0',
        addressPollSec: 30,
        renewBeforeDays: 14,
      }),
    ).toMatchObject({ port: 8443, interface: 'en0', addressPollSec: 30, renewBeforeDays: 14 })
  })

  it('accepts both certificate modes and rejects anything else (§15.2)', () => {
    expect(
      PluginConfigSchema.parse({ server: 'https://api.example.com', certMode: 'acme' }).certMode,
    ).toBe('acme')
    expect(
      PluginConfigSchema.parse({ server: 'https://api.example.com', certMode: 'local-ca' }).certMode,
    ).toBe('local-ca')
    expect(() =>
      PluginConfigSchema.parse({ server: 'https://api.example.com', certMode: 'self-signed' }),
    ).toThrow()
  })

  it.each([
    [{}],
    [{ server: 'not-a-url' }],
    [{ server: 'https://api.example.com', port: 0 }],
    [{ server: 'https://api.example.com', port: 70_000 }],
    [{ server: 'https://api.example.com', addressPollSec: 5 }],
    [{ server: 'https://api.example.com', renewBeforeDays: 0 }],
  ])('rejects invalid config %j', (config) => {
    expect(() => PluginConfigSchema.parse(config)).toThrow()
  })
})
