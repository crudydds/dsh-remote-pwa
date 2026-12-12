import { z } from 'zod'

/** Plugin state machine, docs/CONTRACTS.md §5. */
export const PLUGIN_STATES = ['unbound', 'awaiting_approval', 'bound', 'issuing_cert', 'ready'] as const

export const PluginStateSchema = z.enum(PLUGIN_STATES)

export type PluginState = z.infer<typeof PluginStateSchema>

/**
 * Degraded conditions. They never overwrite an applied `ready` configuration; they
 * are only surfaced on the settings card while the host keeps running.
 *
 * `config_error` is the local counter-part of `server_unreachable`: it means
 * `applyListenerConfig` was rejected by DSH (CONTRACTS §10.3), never a network outage.
 *
 * `acme_error` and `ca_error` are the two certificate-mode specific failures:
 * `acme_error` belongs to the DNS-01 path, `ca_error` to the local private CA
 * (`certMode=local-ca`, CONTRACTS §15.4). They are distinct so the card can tell
 * "the public chain could not be issued" apart from "the local root could not be
 * read or created".
 */
export const DEGRADATION_REASONS = [
  'no_ipv6',
  'dns_error',
  'acme_error',
  'ca_error',
  'server_unreachable',
  'config_error',
  'revoked',
] as const

export const DegradationReasonSchema = z.enum(DEGRADATION_REASONS)

export type DegradationReason = z.infer<typeof DegradationReasonSchema>

/** States that mean the host is usable (a listener may be configured and running). */
export const READY_PLUGIN_STATES: readonly PluginState[] = ['bound', 'issuing_cert', 'ready']

/**
 * Transition table for the plugin state machine. `null` marks a transition that is
 * not part of the contract; the core task uses it to reject illegal moves.
 */
const TRANSITIONS: Readonly<Record<PluginState, readonly PluginState[]>> = {
  unbound: ['awaiting_approval'],
  awaiting_approval: ['bound', 'unbound'],
  bound: ['issuing_cert', 'unbound'],
  issuing_cert: ['ready', 'bound', 'unbound'],
  ready: ['issuing_cert', 'unbound'],
}

export function canTransitionPluginState(from: PluginState, to: PluginState): boolean {
  return TRANSITIONS[from].includes(to)
}

/** All legal transitions from `from`, in declaration order. */
export function pluginStateTransitions(from: PluginState): readonly PluginState[] {
  return TRANSITIONS[from]
}
