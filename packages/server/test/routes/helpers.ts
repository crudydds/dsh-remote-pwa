/**
 * Route-test harness.
 *
 * Every test runs against a real PostgreSQL (PGlite) in a temporary directory
 * and a fully assembled Fastify app, so the routes, the domain layer and the SQL
 * are exercised together. Nothing touches `$DSH_HOME` or the network.
 */

import { randomUUID } from 'node:crypto'

import type { FastifyInstance } from 'fastify'

import type { ProbeResult, Prober } from '@dsh-link/shared'

import { createApp, loadServerConfig, type ServerConfig } from '../../src/app.js'
import { issueSession, sha256Hex } from '../../src/domain/index.js'
import { signSessionCookie } from '../../src/routes/auth.js'
import { createTestContext, type TestContext } from '../harness.js'

/** A prober double that records its calls and returns a fixed verdict. */
export class RecordingProber implements Prober {
  readonly calls: { ipv6: string; port: number; servername: string }[] = []
  /** When set, `probe` throws instead of answering (500-path test). */
  failure: Error | null = null
  result: ProbeResult | null = null

  async probe(target: { ipv6: string; port: number; servername: string }): Promise<ProbeResult> {
    this.calls.push(target)
    if (this.failure !== null) throw this.failure
    return (
      this.result ?? {
        status: 'reachable',
        latencyMs: 12,
        checkedAt: new Date().toISOString(),
        source: 'prober',
      }
    )
  }
}

export interface RouteTestContext {
  app: FastifyInstance
  harness: TestContext
  config: ServerConfig
  prober: RecordingProber
  cleanup(): Promise<void>
}

/** Headers the web client sends on every write. */
export function csrfHeaders(): Record<string, string> {
  return { 'x-dshlink-client': '1', origin: 'https://api.example.com' }
}

/** `Authorization: Bearer <token>`. */
export function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` }
}

/** Cookie header for a session token. */
export function cookieFor(signedValue: string): Record<string, string> {
  return { cookie: `dshlink_session=${signedValue}` }
}

export async function createRouteTestContext(): Promise<RouteTestContext> {
  const harness = await createTestContext()
  const config = loadServerConfig(
    {
      PUBLIC_URL: 'https://api.example.com',
      DSH_BASE_DOMAIN: 'dsh.example.com',
      SESSION_SECRET: 'test-session-secret-0123456789abcdef',
      ADMIN_TOKEN: 'test-admin-token-0123456789',
      DATABASE_URL: 'pglite:',
      LOG_LEVEL: 'silent',
    },
    { version: 'test-version' },
  )
  const prober = new RecordingProber()
  const app = await createApp({
    config,
    ctx: harness.ctx,
    prober,
    version: 'test-version',
    logger: harness.logger,
  })
  const cleanup = async (): Promise<void> => {
    await app.close()
    await harness.cleanup()
  }
  return { app, harness, config, prober, cleanup }
}

/** Insert an active device and return its id. */
export async function seedDevice(
  harness: TestContext,
  name = 'Pixel',
  platform = 'android',
): Promise<string> {
  const id = randomUUID()
  await harness.repos.devices.create({
    id,
    publicKeyJwk: { kty: 'EC', crv: 'P-256', x: `x-${id}`, y: `y-${id}` },
    name,
    platform,
  })
  return id
}

const SUBDOMAIN_ALPHABET = '23456789abcdefghjklmnopqrstvwxyz'
let hostSeq = 0

/** Insert a live host whose plaintext device token the test knows. */
export async function seedHost(
  harness: TestContext,
  token = 'host-token',
): Promise<{ id: string; fqdn: string; subdomain: string; token: string }> {
  hostSeq += 1
  // 6 symbols from the contract alphabet (the wire schema validates it).
  const subdomain = `abcde${SUBDOMAIN_ALPHABET[hostSeq % SUBDOMAIN_ALPHABET.length] as string}`
  const host = await harness.repos.hosts.create({
    id: randomUUID(),
    subdomain,
    fqdn: `${subdomain}.dsh.example.com`,
    tokenHash: sha256Hex(token),
  })
  return { id: host.id, fqdn: host.fqdn, subdomain, token }
}

/** Issue a session and return the signed cookie value. */
export async function seedSession(
  harness: TestContext,
  config: ServerConfig,
  deviceId: string,
  options: { stepUp?: boolean } = {},
): Promise<{ cookie: string; sessionId: string }> {
  const session = await issueSession(harness.ctx, { deviceId })
  if (options.stepUp === true) {
    await harness.repos.sessions.setStepup(session.sessionId, new Date(harness.clock.now()))
  }
  return {
    cookie: signSessionCookie(session.token, config.sessionSecret),
    sessionId: session.sessionId,
  }
}
