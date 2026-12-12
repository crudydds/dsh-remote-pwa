import { describe, expect, it } from 'vitest'
import type { ListenerConfig, Logger } from '@dsh-link/shared'
import {
  DshConfigAdapter,
  REMOTE_BROWSER_SESSION_KEY,
  evaluateStartupExpression,
  isBrowserSessionSecretRecord,
  jsExprValueTable,
  listenerConfigFrom,
  listenerRowConfigs,
} from '../../src/dsh/dsh-adapter.js'
import type { ConfigEntryLike, WebStartupLike } from '../../src/dsh/context.js'

/**
 * The DSH-facing adapter is tested with an in-memory `configEditor` / `credentials`
 * fake, so the row plan can be asserted without a DSH process. The rig
 * (`scripts/rig/run-t7.sh`) is what proves the same calls against 0.2.3-alpha.4.
 */

const STARTUP: WebStartupLike = {
  host: '::1',
  port: 39_080,
  tls: null,
  publicUrl: 'http://127.0.0.1:39080/',
  trustedHosts: ['localhost'],
}

/** The three shipped rows exactly as the bundle declares them (`!!js` nodes included). */
function shippedRows(): Record<'webserver' | 'web-runtime' | 'connection', Record<string, unknown>> {
  return {
    webserver: {
      host: { __jsExpr: "ctx.webStartup.host ?? '127.0.0.1'" },
      port: { __jsExpr: 'ctx.webStartup.port ?? 3080' },
      tls: { __jsExpr: 'ctx.webStartup.tls' },
      compression: 'gzip',
      compressionLevel: 1,
      compressionThresholdBytes: 1024,
    },
    'web-runtime': { publicUrl: { __jsExpr: 'ctx.webStartup.publicUrl' }, surfaceContext: true },
    connection: { trustedHosts: { __jsExpr: 'ctx.webStartup.trustedHosts' } },
  }
}

const NEXT: ListenerConfig = {
  host: '::1',
  port: 39_082,
  certFile: '/tmp/dsh-link/cert.pem',
  keyFile: '/tmp/dsh-link/key.pem',
  publicUrl: 'https://[::1]:39082/',
  trustedHosts: ['localhost', 'test.dsh-link.test'],
}

class RecordingLogger implements Logger {
  readonly lines: string[] = []
  debug(message: string): void { this.lines.push(`debug ${message}`) }
  info(message: string): void { this.lines.push(`info ${message}`) }
  warn(message: string): void { this.lines.push(`warn ${message}`) }
  error(message: string): void { this.lines.push(`error ${message}`) }
}

class FakeEditor {
  readonly rows: Record<string, Record<string, unknown>>
  readonly names: Record<string, string>
  readonly calls: string[] = []
  readonly written: Record<string, unknown>[] = []

  constructor(rows: Record<string, Record<string, unknown>>, names: Record<string, string> = {}) {
    this.rows = rows
    this.names = names
  }

  entries(): ConfigEntryLike[] {
    return Object.entries(this.rows).map(([id, config]) => ({
      options: { id, ...(this.names[id] === undefined ? {} : { name: this.names[id] }), config },
    }))
  }

  async edit(entry: ConfigEntryLike, change: (current: Record<string, unknown>) => Record<string, unknown>): Promise<void> {
    const id = entry.options.id ?? ''
    this.calls.push(id)
    const next = change(structuredClone(this.rows[id] ?? {}))
    this.rows[id] = structuredClone(next)
    this.written.push(next)
  }
}

function adapterWith(options: {
  rows?: Record<string, Record<string, unknown>>
  startup?: WebStartupLike | undefined
  services?: Record<string, unknown>
  logger?: Logger
}) {
  const services: Record<string, unknown> = { webStartup: STARTUP, ...options.services }
  if (options.startup !== undefined) services.webStartup = options.startup
  const logger = options.logger ?? new RecordingLogger()
  const rows = options.rows ?? shippedRows()
  const editor = new FakeEditor(rows, {
    webserver: '@deepseek-ai/dsh-host-webserver',
    'web-runtime': '@deepseek-ai/dsh-web-app',
    connection: '@deepseek-ai/dsh-client-connection',
    'remote-connection': '@deepseek-ai/dsh-client-remote-connection',
  })
  services.configEditor = editor
  const ctx = { get: (key: string) => services[key], logger: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} } }
  return { adapter: new DshConfigAdapter({ ctx, logger }), editor, services, rows }
}

describe('evaluateStartupExpression', () => {
  it('resolves the six documented webStartup expressions', () => {
    expect(evaluateStartupExpression("ctx.webStartup.host ?? '127.0.0.1'", STARTUP)).toEqual({ resolved: true, value: '::1' })
    expect(evaluateStartupExpression('ctx.webStartup.port ?? 3080', STARTUP)).toEqual({ resolved: true, value: 39_080 })
    expect(evaluateStartupExpression('ctx.webStartup.trustedHosts', STARTUP)).toEqual({ resolved: true, value: ['localhost'] })
    expect(evaluateStartupExpression('ctx.webStartup.tls', STARTUP)).toEqual({ resolved: true, value: null })
  })

  it('leaves unknown expressions unresolved instead of guessing', () => {
    expect(evaluateStartupExpression('someOther.provider()', STARTUP).resolved).toBe(false)
    expect(evaluateStartupExpression('ctx.webStartup.host', undefined).resolved).toBe(false)
  })
})

describe('listenerRowConfigs', () => {
  it('names every missing row', () => {
    const { webserver } = shippedRows()
    expect(() => listenerRowConfigs([{ options: { id: 'webserver', config: webserver } }])).toThrow(/web-runtime/u)
  })
})

describe('listenerConfigFrom', () => {
  it('resolves the literal and !!js values into a ListenerConfig', () => {
    const { rows } = listenerRowConfigs(new FakeEditor(shippedRows()).entries())
    expect(listenerConfigFrom(rows, STARTUP)).toEqual({
      host: '::1',
      port: 39_080,
      publicUrl: 'http://127.0.0.1:39080/',
      trustedHosts: ['localhost'],
    })
  })

  it('prefers a literal written into the row over the startup value', () => {
    const rows = shippedRows()
    rows.webserver.host = '::'
    const { rows: configs } = listenerRowConfigs(new FakeEditor(rows).entries())
    expect(listenerConfigFrom(configs, STARTUP).host).toBe('::')
  })

  it('refuses to guess an unresolvable host or port', () => {
    const rows = shippedRows()
    rows.webserver.host = { __jsExpr: 'mystery()' }
    const { rows: configs } = listenerRowConfigs(new FakeEditor(rows).entries())
    expect(() => listenerConfigFrom(configs, STARTUP)).toThrow(/webserver\.host/u)
  })
})

describe('jsExprValueTable', () => {
  it('keys evaluated values by their expression source', () => {
    const table = jsExprValueTable(Object.values(shippedRows()), STARTUP)
    expect(table['ctx.webStartup.trustedHosts']).toEqual(['localhost'])
    expect(table['ctx.webStartup.tls']).toBeNull()
  })
})

describe('readListenerConfig', () => {
  it('reads host/port/publicUrl/trustedHosts through the editor', async () => {
    const { adapter } = adapterWith({})
    await expect(adapter.readListenerConfig()).resolves.toMatchObject({
      host: '::1',
      port: 39_080,
      trustedHosts: ['localhost'],
    })
  })

  it('throws when ctx.configEditor is missing', async () => {
    const ctx = { get: () => undefined, logger: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} } }
    const adapter = new DshConfigAdapter({ ctx, logger: new RecordingLogger() })
    await expect(adapter.readListenerConfig()).rejects.toThrow(/configEditor/u)
  })
})

describe('applyListenerConfig', () => {
  it('writes the three rows in webserver → web-runtime → connection order', async () => {
    const { adapter, editor } = adapterWith({})
    await adapter.applyListenerConfig(NEXT)
    expect(editor.calls).toEqual(['webserver', 'web-runtime', 'connection'])
    const [webserver, webRuntime, connection] = editor.written as unknown as Record<string, Record<string, unknown>>[]
    expect(webserver).toMatchObject({
      host: '::1',
      port: 39_082,
      tls: { certFile: '/tmp/dsh-link/cert.pem', keyFile: '/tmp/dsh-link/key.pem' },
      compression: 'gzip',
      compressionLevel: 1,
      compressionThresholdBytes: 1024,
    })
    expect(webRuntime).toMatchObject({ publicUrl: 'https://[::1]:39082/', surfaceContext: true })
    expect(connection).toMatchObject({ trustedHosts: ['localhost', 'test.dsh-link.test'] })
  })

  it('preserves untouched keys of each row (whole-row replacement)', async () => {
    const { adapter, editor } = adapterWith({})
    await adapter.applyListenerConfig(NEXT)
    expect(Object.keys(editor.rows.webserver ?? {}).sort()).toEqual(
      ['compression', 'compressionLevel', 'compressionThresholdBytes', 'host', 'port', 'tls'],
    )
  })

  it('is idempotent: a second identical apply writes nothing', async () => {
    const { adapter, editor } = adapterWith({})
    await adapter.applyListenerConfig(NEXT)
    editor.calls.length = 0
    await adapter.applyListenerConfig(NEXT)
    expect(editor.calls).toEqual([])
  })

  it('reports each rewritten row so the Fetch routes can be rebuilt (§13.3)', async () => {
    const applied: string[] = []
    const { editor, services } = adapterWith({})
    const adapter = new DshConfigAdapter({
      ctx: { get: (key: string) => services[key], logger: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} } },
      logger: new RecordingLogger(),
      onApplied: (row) => applied.push(row),
    })
    await adapter.applyListenerConfig(NEXT)
    expect(applied).toEqual(['webserver', 'web-runtime', 'connection'])
    expect(editor.calls).toHaveLength(3)
  })

  it('warns when a literal replaces a !!js value (frozen startup flag)', async () => {
    const logger = new RecordingLogger()
    const { adapter } = adapterWith({ logger })
    await adapter.applyListenerConfig(NEXT)
    expect(logger.lines.some((line) => line.includes('frozen-startup-args'))).toBe(true)
  })
})

describe('revokeAllRemoteSessions', () => {
  class FakeCredentials {
    readonly records = new Map<string, { kind: string; payload?: unknown }>()
    readonly keys: string[] = []

    /** Mirrors `CredentialProvider.modifyRecord`: `mutate` is awaited, `undefined` declines the write */
    async modifyRecord(
      key: string,
      mutate: (current: { kind: string; payload?: unknown } | undefined) => { kind: string; payload?: unknown } | undefined | Promise<{ kind: string; payload?: unknown } | undefined>,
    ) {
      this.keys.push(key)
      // dsh-credentials awaits the mutator and leaves the record untouched on `undefined`.
      const next = await mutate(this.records.get(key))
      if (next !== undefined) this.records.set(key, next)
      return this.records.get(key)
    }
  }

  function withRemoteRow() {
    const rows = shippedRows() as Record<string, Record<string, unknown>>
    rows['remote-connection'] = { cookieMaxAgeDays: 30 }
    const credentials = new FakeCredentials()
    credentials.records.set(REMOTE_BROWSER_SESSION_KEY, { kind: 'grant', payload: { version: 1, secret: 'old-secret' } })
    const remoteConnection = { instance: 1 }
    const { adapter, editor, services } = adapterWith({
      rows,
      services: { credentials, remoteConnection },
    })
    return { adapter, editor, services, credentials, remoteConnection }
  }

  it('rotates the single browser-session secret (all cookies die with it)', async () => {
    const { adapter, credentials } = withRemoteRow()
    await adapter.revokeAllRemoteSessions()
    const payload = credentials.records.get(REMOTE_BROWSER_SESSION_KEY)?.payload as { version: number; secret: string }
    expect(payload.version).toBe(1)
    expect(payload.secret).not.toBe('old-secret')
    expect(Buffer.from(payload.secret, 'base64url')).toHaveLength(32)
  })

  it('reads the rotated record back through modifyRecord (write, then a declined read)', async () => {
    const { adapter, credentials } = withRemoteRow()
    await adapter.revokeAllRemoteSessions()
    // One write plus one read through the same seam, in that order.
    expect(credentials.keys).toEqual([REMOTE_BROWSER_SESSION_KEY, REMOTE_BROWSER_SESSION_KEY])
  })

  it('fails loudly when the read-back record would not satisfy the Remote plugin', async () => {
    const rows = shippedRows() as Record<string, Record<string, unknown>>
    rows['remote-connection'] = {}
    // A store that silently keeps a non-canonical record: 31 bytes, padded encoding.
    const credentials = {
      modifyRecord: async () => ({ kind: 'grant', payload: { version: 1, secret: 'A'.repeat(31) + '=' } }),
    }
    const { adapter } = adapterWith({ rows, services: { credentials } })
    await expect(adapter.revokeAllRemoteSessions()).rejects.toThrow(/did not keep/u)
  })

  it('fails loudly when the stored record carries an extra payload key', async () => {
    const rows = shippedRows() as Record<string, Record<string, unknown>>
    rows['remote-connection'] = {}
    const credentials = {
      modifyRecord: async () => ({
        kind: 'grant',
        payload: { version: 1, secret: 'A'.repeat(43), extra: true },
      }),
    }
    const { adapter } = adapterWith({ rows, services: { credentials } })
    await expect(adapter.revokeAllRemoteSessions()).rejects.toThrow(/did not keep/u)
  })

  it('finds the owning row by plugin name and reloads it (§13.5)', async () => {
    const { adapter, editor } = withRemoteRow()
    await adapter.revokeAllRemoteSessions()
    expect(editor.calls).toEqual(['remote-connection'])
  })

  it('reports "no reload" when DSH reconciles an unchanged row as a no-op (§13.4)', async () => {
    const { adapter } = withRemoteRow()
    await adapter.revokeAllRemoteSessions()
    expect(adapter.lastRevocationReloadApplied).toBe(false)
  })

  it('reports the reload when the service instance actually changed', async () => {
    const { adapter, editor, services } = withRemoteRow()
    const original = editor.edit.bind(editor)
    editor.edit = async (entry, change) => {
      await original(entry, change)
      services.remoteConnection = { instance: 2 }
    }
    await adapter.revokeAllRemoteSessions()
    expect(adapter.lastRevocationReloadApplied).toBe(true)
  })

  it('fails loudly when the credential store does not keep the rotation', async () => {
    const rows = shippedRows() as Record<string, Record<string, unknown>>
    rows['remote-connection'] = {}
    const credentials = {
      modifyRecord: async () => undefined,
    }
    const { adapter } = adapterWith({ rows, services: { credentials } })
    await expect(adapter.revokeAllRemoteSessions()).rejects.toThrow(/did not keep/u)
  })
})

describe('isBrowserSessionSecretRecord', () => {
  const secret = 'A'.repeat(43) // 43 base64url chars = 32 bytes, the length readSecret() demands
  const valid = { kind: 'grant', payload: { version: 1, secret } }

  it('accepts exactly the shape readSecret() documents', () => {
    expect(isBrowserSessionSecretRecord(valid)).toBe(true)
    expect(isBrowserSessionSecretRecord(valid, secret)).toBe(true)
  })

  it('rejects every deviation readSecret() rejects', () => {
    // kind must be grant (remote-auth.ts:42)
    expect(isBrowserSessionSecretRecord({ kind: 'reference', payload: { version: 1, secret } })).toBe(false)
    // absent record
    expect(isBrowserSessionSecretRecord(undefined)).toBe(false)
    // version must be 1 (remote-auth.ts:43)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: { version: 2, secret } })).toBe(false)
    // exactly two payload keys (remote-auth.ts:43)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: { version: 1, secret, extra: 1 } })).toBe(false)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: { version: 1 } })).toBe(false)
    // payload must be a plain object, not an array or a string
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: [1, 2] })).toBe(false)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: 'secret' })).toBe(false)
    // secret must be canonical base64url decoding to exactly 32 bytes (remote-auth.ts:50-57)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: { version: 1, secret: 'short' } })).toBe(false)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: { version: 1, secret: `${secret}=` } })).toBe(false)
    expect(isBrowserSessionSecretRecord({ kind: 'grant', payload: { version: 1, secret: 'A'.repeat(31) } })).toBe(false)
  })

  it('compares against an expected secret when asked', () => {
    expect(isBrowserSessionSecretRecord(valid, 'another-secret')).toBe(false)
  })
})
