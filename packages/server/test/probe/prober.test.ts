/**
 * Prober tests (docs/TASKS.md T4, acceptance item 4).
 *
 * All servers are local: a TLS server on `[::1]` with the embedded self-signed
 * CA, a closed port, and a TCP server that never completes a handshake.
 */

import { createServer as createNetServer, type Server as NetServer, type Socket } from 'node:net'
import { createServer as createTlsServer, type Server as TlsServer } from 'node:tls'
import type { AddressInfo } from 'node:net'

import { afterEach, describe, expect, it } from 'vitest'

import type { ProbeResult } from '@dsh-link/shared'

import { createDirectProber } from '../../src/probe/direct.js'
import { createProber } from '../../src/probe/index.js'
import { createRemoteProber } from '../../src/probe/remote.js'
import {
  TEST_CA_PEM,
  TEST_SERVER_CERT_PEM,
  TEST_SERVER_KEY_PEM,
  TEST_SERVER_NAME,
  TEST_WRONG_NAME,
} from './fixtures.js'

interface Running {
  port: number
  close(): Promise<void>
}

async function startTlsServer(): Promise<Running> {
  const server: TlsServer = createTlsServer(
    { key: TEST_SERVER_KEY_PEM, cert: TEST_SERVER_CERT_PEM },
    (socket) => {
      socket.end()
    },
  )
  await new Promise<void>((resolve) => server.listen({ host: '::1', port: 0 }, resolve))
  return {
    port: (server.address() as AddressInfo).port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

/** Accept TCP connections and never answer the TLS ClientHello. */
async function startBlackholeServer(): Promise<Running> {
  const sockets: Socket[] = []
  const server: NetServer = createNetServer((socket) => {
    sockets.push(socket)
  })
  await new Promise<void>((resolve) => server.listen({ host: '::1', port: 0 }, resolve))
  return {
    port: (server.address() as AddressInfo).port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy()
        server.close(() => resolve())
      }),
  }
}

let running: Running | null = null

afterEach(async () => {
  if (running !== null) {
    await running.close()
    running = null
  }
})

describe('direct prober', () => {
  it('reports reachable for a TLS server whose chain and name validate', async () => {
    running = await startTlsServer()
    const prober = createDirectProber({ timeoutMs: 2_000, ca: TEST_CA_PEM })
    const result = await prober.probe({
      ipv6: '::1',
      port: running.port,
      servername: TEST_SERVER_NAME,
    })

    expect(result.status).toBe('reachable')
    expect(result.source).toBe('prober')
    expect(result.reason).toBeUndefined()
    expect(typeof result.latencyMs).toBe('number')
    expect(Date.parse(result.checkedAt)).not.toBeNaN()
  })

  it('reports unreachable/refused for a closed port', async () => {
    const server = await startTlsServer()
    await server.close()
    const prober = createDirectProber({ timeoutMs: 2_000, ca: TEST_CA_PEM })
    const result = await prober.probe({ ipv6: '::1', port: server.port, servername: TEST_SERVER_NAME })

    expect(result.status).toBe('unreachable')
    expect(result.reason).toBe('refused')
  })

  it('reports unreachable/tls when the certificate name does not match', async () => {
    running = await startTlsServer()
    const prober = createDirectProber({ timeoutMs: 2_000, ca: TEST_CA_PEM })
    const result = await prober.probe({
      ipv6: '::1',
      port: running.port,
      servername: TEST_WRONG_NAME,
    })

    expect(result.status).toBe('unreachable')
    expect(result.reason).toBe('tls')
  })

  it('reports unreachable/tls when the certificate is not trusted', async () => {
    running = await startTlsServer()
    // No `ca` injection: the self-signed CA must be rejected.
    const prober = createDirectProber({ timeoutMs: 2_000 })
    const result = await prober.probe({
      ipv6: '::1',
      port: running.port,
      servername: TEST_SERVER_NAME,
    })

    expect(result.status).toBe('unreachable')
    expect(result.reason).toBe('tls')
  })

  it('gives up with unreachable/timeout inside the configured budget', async () => {
    running = await startBlackholeServer()
    const prober = createDirectProber({ timeoutMs: 300 })
    const startedAt = Date.now()
    const result = await prober.probe({
      ipv6: '::1',
      port: running.port,
      servername: TEST_SERVER_NAME,
    })
    const elapsed = Date.now() - startedAt

    expect(result.status).toBe('unreachable')
    expect(result.reason).toBe('timeout')
    expect(elapsed).toBeLessThan(2_000)
  })

  it('defaults to a five second budget', async () => {
    running = await startBlackholeServer()
    const prober = createDirectProber()
    const startedAt = Date.now()
    const result = await prober.probe({
      ipv6: '::1',
      port: running.port,
      servername: TEST_SERVER_NAME,
    })
    const elapsed = Date.now() - startedAt
    expect(result.reason).toBe('timeout')
    expect(elapsed).toBeGreaterThanOrEqual(4_000)
    expect(elapsed).toBeLessThan(7_000)
  }, 15_000)
})

describe('remote prober', () => {
  it('POSTs the target as JSON and adopts the node verdict', async () => {
    const requests: { url: string; body: unknown; method: string }[] = []
    const expected: ProbeResult = {
      status: 'reachable',
      latencyMs: 7,
      checkedAt: '2026-01-01T00:00:00.000Z',
      source: 'prober',
    }
    const prober = createRemoteProber({
      url: 'https://prober.example.com/probe',
      fetch: async (url, init) => {
        requests.push({ url, method: init.method, body: JSON.parse(init.body) })
        return { ok: true, status: 200, json: async () => expected }
      },
    })

    const result = await prober.probe({ ipv6: '2a00::1', port: 8443, servername: 'abc.dsh.test' })

    expect(result).toEqual(expected)
    expect(requests).toHaveLength(1)
    expect(requests[0]?.url).toBe('https://prober.example.com/probe')
    expect(requests[0]?.method).toBe('POST')
    expect(requests[0]?.body).toEqual({ ipv6: '2a00::1', port: 8443, servername: 'abc.dsh.test' })
  })

  it('degrades to unavailable when the node fails or answers garbage', async () => {
    const failing = createRemoteProber({
      url: 'https://prober.example.com/probe',
      fetch: async () => {
        throw new Error('node down')
      },
    })
    expect(
      (await failing.probe({ ipv6: '2a00::1', port: 1, servername: 'a.test' })).status,
    ).toBe('unavailable')

    const garbage = createRemoteProber({
      url: 'https://prober.example.com/probe',
      fetch: async () => ({ ok: true, status: 200, json: async () => ({ nope: true }) }),
    })
    expect(
      (await garbage.probe({ ipv6: '2a00::1', port: 1, servername: 'a.test' })).status,
    ).toBe('unavailable')
  })
})

describe('prober selection', () => {
  it('prefers the remote node when PROBER_URL is set', async () => {
    let directCalls = 0
    const prober = createProber({
      proberUrl: 'https://prober.example.com/probe',
      remote: {
        fetch: async () => ({
          ok: true,
          status: 200,
          json: async () => ({
            status: 'reachable',
            checkedAt: '2026-01-01T00:00:00.000Z',
            source: 'prober',
          }),
        }),
      },
      direct: {
        timeoutMs: 200,
        connectImpl: (() => {
          directCalls += 1
          throw new Error('direct must not be used')
        }) as never,
      },
    })

    const result = await prober.probe({ ipv6: '::1', port: 443, servername: 'a.test' })
    expect(result.status).toBe('reachable')
    expect(directCalls).toBe(0)
  })

  it('answers unavailable when neither a remote node nor a direct prober is usable', async () => {
    const prober = createProber({ disableDirect: true })
    const result = await prober.probe({ ipv6: '2a00::1', port: 443, servername: 'a.test' })
    expect(result.status).toBe('unavailable')
    expect(result.source).toBe('prober')
  })
})
