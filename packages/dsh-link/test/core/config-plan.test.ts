import { describe, expect, it } from 'vitest'
import type { ListenerConfig } from '@dsh-link/shared'
import {
  LISTENER_ROW_IDS,
  formatPublicUrl,
  isJsExprNode,
  jsExpr,
  mergeRowConfig,
  planListenerConfig,
  type ConfigPlanWarning,
  type ListenerRowConfigs,
  type RowConfig,
} from '../../src/core/config-plan.js'

/**
 * The three rows exactly as `configEditor.entries()[].current` returns them after
 * `docs/spikes/config-editor.md` (which observed 6 `!!js` values in total).
 */
const WEBSERVER: RowConfig = {
  host: jsExpr("ctx.webStartup.host ?? '127.0.0.1'"),
  port: jsExpr('ctx.webStartup.port ?? 3080'),
  tls: jsExpr('ctx.webStartup.tls'),
  compression: 'gzip',
  compressionLevel: 1,
  compressionThresholdBytes: 1024,
}

const WEB_RUNTIME: RowConfig = {
  publicUrl: jsExpr('ctx.webStartup.publicUrl'),
  surfaceContext: true,
  openBrowser: jsExpr('ctx.webStartup.openBrowser'),
  printUrl: true,
}

const CONNECTION: RowConfig = {
  trustedHosts: jsExpr('ctx.webStartup.trustedHosts'),
}

const ROWS: ListenerRowConfigs = {
  webserver: WEBSERVER,
  'web-runtime': WEB_RUNTIME,
  connection: CONNECTION,
}

const NEXT: ListenerConfig = {
  host: '2001:db8:1::1',
  port: 3080,
  certFile: '/home/user/.dsh/dsh-link/cert.pem',
  keyFile: '/home/user/.dsh/dsh-link/key.pem',
  trustedHosts: [],
}

describe('mergeRowConfig (整行替换 + 保留其他键)', () => {
  it('keeps every other key of the row', () => {
    const merged = mergeRowConfig(
      { host: '127.0.0.1', port: 3080, compression: 'gzip', compressionLevel: 1 },
      { port: 8443 },
    )
    expect(merged).toEqual({
      host: '127.0.0.1',
      port: 8443,
      compression: 'gzip',
      compressionLevel: 1,
    })
  })

  it('replaces a !!js value with the evaluated value from the passed table', () => {
    const warnings: ConfigPlanWarning[] = []
    const merged = mergeRowConfig(
      { trustedHosts: jsExpr('ctx.webStartup.trustedHosts') },
      {},
      {
        row: 'connection',
        resolveKeys: ['trustedHosts'],
        jsExprValues: { 'ctx.webStartup.trustedHosts': ['localhost', 'dsh.example.test'] },
        onWarning: (warning) => warnings.push(warning),
      },
    )

    expect(merged.trustedHosts).toEqual(['localhost', 'dsh.example.test'])
    expect(warnings).toEqual([])
  })

  it('keeps the expression and warns when the evaluation table has no entry', () => {
    const warnings: ConfigPlanWarning[] = []
    const merged = mergeRowConfig(
      { trustedHosts: jsExpr('ctx.webStartup.trustedHosts') },
      {},
      {
        row: 'connection',
        resolveKeys: ['trustedHosts'],
        onWarning: (warning) => warnings.push(warning),
      },
    )

    expect(isJsExprNode(merged.trustedHosts)).toBe(true)
    expect(warnings).toHaveLength(1)
    expect(warnings[0]?.code).toBe('unresolved-js-expr')
    expect(warnings[0]?.key).toBe('trustedHosts')
  })

  it('warns before a literal overwrites a !!js value (冻结启动参数)', () => {
    const warnings: ConfigPlanWarning[] = []
    mergeRowConfig(
      { host: jsExpr('ctx.webStartup.host') },
      { host: '2001:db8:1::1' },
      { row: 'webserver', onWarning: (warning) => warnings.push(warning) },
    )

    expect(warnings.map((warning) => warning.code)).toEqual(['frozen-startup-args'])
    expect(warnings[0]?.message).toContain('startup parameter')
  })

  it('warns when a required key is missing from the merged row', () => {
    const warnings: ConfigPlanWarning[] = []
    mergeRowConfig(
      { port: 3080 },
      { port: 8443 },
      {
        row: 'webserver',
        requiredKeys: ['host', 'port', 'tls'],
        onWarning: (warning) => warnings.push(warning),
      },
    )

    expect(warnings.filter((warning) => warning.code === 'missing-key').map((w) => w.key)).toEqual([
      'host',
      'tls',
    ])
  })

  it('skips undefined patch values so optional fields never erase a key', () => {
    const merged = mergeRowConfig({ host: '127.0.0.1', port: 3080 }, { certFile: undefined })
    expect(merged).toEqual({ host: '127.0.0.1', port: 3080 })
  })
})

describe('planListenerConfig', () => {
  it('returns three complete rows that preserve every untouched key', () => {
    const plan = planListenerConfig({
      next: NEXT,
      current: ROWS,
      jsExprValues: {
        'ctx.webStartup.trustedHosts': ['localhost', '--trusted-host-from-flag.test'],
        'ctx.webStartup.host': '127.0.0.1',
      },
      trustedHostNames: ['abc234.dsh.example.test'],
    })

    expect(LISTENER_ROW_IDS).toEqual(['webserver', 'web-runtime', 'connection'])

    // webserver: the three listener keys are literals, everything else survives.
    expect(plan.rows.webserver).toEqual({
      host: '2001:db8:1::1',
      port: 3080,
      tls: { certFile: NEXT.certFile, keyFile: NEXT.keyFile },
      compression: 'gzip',
      compressionLevel: 1,
      compressionThresholdBytes: 1024,
    })

    // web-runtime: only publicUrl changes; the openBrowser !!js survives untouched.
    expect(plan.rows['web-runtime'].publicUrl).toBe('https://[2001:db8:1::1]:3080/')
    expect(plan.rows['web-runtime'].surfaceContext).toBe(true)
    expect(plan.rows['web-runtime'].printUrl).toBe(true)
    expect(plan.rows['web-runtime'].openBrowser).toEqual(jsExpr('ctx.webStartup.openBrowser'))

    // connection: the startup flags are preserved and the new name appended.
    expect(plan.rows.connection.trustedHosts).toEqual([
      'localhost',
      '--trusted-host-from-flag.test',
      'abc234.dsh.example.test',
    ])

    // Every literal write over a !!js value is reported as frozen.
    const frozen = plan.warnings
      .filter((warning) => warning.code === 'frozen-startup-args')
      .map((warning) => `${warning.row}.${warning.key}`)
    expect(frozen.sort()).toEqual([
      'connection.trustedHosts',
      'web-runtime.publicUrl',
      'webserver.host',
      'webserver.port',
      'webserver.tls',
    ])
  })

  it('keeps connection.trustedHosts as !!js (and warns) when no evaluated value is supplied', () => {
    const plan = planListenerConfig({ next: NEXT, current: ROWS })

    expect(isJsExprNode(plan.rows.connection.trustedHosts)).toBe(true)
    const warning = plan.warnings.find(
      (entry) => entry.code === 'unresolved-js-expr' && entry.row === 'connection',
    )
    expect(warning?.message).toContain('403')
  })

  it('uses absolute certificate paths and warns about relative ones', () => {
    const plan = planListenerConfig({
      next: { ...NEXT, certFile: 'relative/cert.pem', keyFile: 'relative/key.pem' },
      current: ROWS,
    })

    expect(plan.rows.webserver.tls).toEqual({
      certFile: 'relative/cert.pem',
      keyFile: 'relative/key.pem',
    })
    expect(
      plan.warnings.filter((warning) => warning.code === 'non-absolute-path'),
    ).toHaveLength(2)
  })

  it('keeps the previous tls value and warns when no certificate is available yet', () => {
    const current: ListenerRowConfigs = {
      ...ROWS,
      webserver: { ...WEBSERVER, tls: { certFile: '/old/cert.pem', keyFile: '/old/key.pem' } },
    }
    const plan = planListenerConfig({
      next: { host: '2001:db8:1::1', port: 3080, trustedHosts: [] },
      current,
      trustedHostNames: ['abc234.dsh.example.test'],
    })

    expect(plan.tls).toBeNull()
    expect(plan.rows.webserver.tls).toEqual({ certFile: '/old/cert.pem', keyFile: '/old/key.pem' })
    expect(plan.warnings.some((warning) => warning.code === 'missing-key' && warning.key === 'tls')).toBe(
      true,
    )
  })

  it('honours an explicit publicUrl and derives trusted names from it', () => {
    const plan = planListenerConfig({
      next: { ...NEXT, publicUrl: 'https://abc234.dsh.example.test/' },
      current: ROWS,
      jsExprValues: { 'ctx.webStartup.trustedHosts': [] },
    })

    expect(plan.publicUrl).toBe('https://abc234.dsh.example.test/')
    expect(plan.rows['web-runtime'].publicUrl).toBe('https://abc234.dsh.example.test/')
    expect(plan.rows.connection.trustedHosts).toEqual(['abc234.dsh.example.test'])
  })

  it('formats IPv6 public URLs with brackets and omits port 443', () => {
    expect(formatPublicUrl('2001:db8::1', 3080)).toBe('https://[2001:db8::1]:3080/')
    expect(formatPublicUrl('2001:db8::1', 443)).toBe('https://[2001:db8::1]/')
    expect(formatPublicUrl('abc234.dsh.example.test', 8443)).toBe(
      'https://abc234.dsh.example.test:8443/',
    )
  })
})
