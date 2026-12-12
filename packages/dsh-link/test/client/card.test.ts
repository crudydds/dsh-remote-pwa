import { afterAll, beforeAll, describe, expect, it } from 'vitest'

/**
 * The settings card is a hand-written bundle, not TypeScript: it executes as a plain
 * script that registers a factory. The test installs a fake `__ModuleLoader__`, imports
 * the file, materialises the factory with a fake `react`, and asserts the pure card
 * logic plus a shallow render — the parts that can be checked without a browser.
 */

interface Registration {
  id: string
  factory: (require: (id: string) => unknown) => Record<string, unknown>
}

const registered: Registration[] = []
let plugin: { name?: string; inject?: string[]; apply: (ctx: unknown) => void; __test: Record<string, unknown> }
let fakeReact: Record<string, unknown>

function textOf(node: unknown): string {
  if (typeof node === 'string') return node
  if (Array.isArray(node)) return node.map(textOf).join(' ')
  if (typeof node === 'object' && node !== null) return textOf((node as { children?: unknown }).children)
  return ''
}


interface FakeNode {
  type: unknown
  props: Record<string, unknown>
  children: unknown
}

/** Flatten a fake-React tree into its element nodes (props included). */
function collectNodes(node: unknown, into: FakeNode[] = []): FakeNode[] {
  if (Array.isArray(node)) {
    for (const child of node) collectNodes(child, into)
    return into
  }
  if (typeof node !== 'object' || node === null) return into
  const candidate = node as { type?: unknown; props?: Record<string, unknown>; children?: unknown }
  if (!('type' in candidate)) return into
  const materialized: FakeNode = {
    type: candidate.type,
    props: candidate.props ?? {},
    children: candidate.children,
  }
  into.push(materialized)
  collectNodes(materialized.children, into)
  return into
}

beforeAll(async () => {
  const globals = globalThis as { __ModuleLoader__?: unknown }
  globals.__ModuleLoader__ = { load: (registration: Registration) => registered.push(registration) }
  const bundleUrl = new URL('../../src/client/bundle.js', import.meta.url).href
  await import(/* @vite-ignore */ bundleUrl)
  fakeReact = {
    createElement: (type: unknown, props: unknown, children: unknown) => ({ type, props, children }),
    useState: (initial: unknown) => [initial, () => undefined],
    useEffect: () => undefined,
  }
  const factory = registered[0]!.factory
  plugin = factory((id: string) => {
    if (id === 'react') return fakeReact
    throw new Error(`unexpected module request: ${id}`)
  }) as typeof plugin
})

afterAll(() => {
  delete (globalThis as { __ModuleLoader__?: unknown }).__ModuleLoader__
})

describe('bundle registration', () => {
  it('registers one module under the package id', () => {
    expect(registered).toHaveLength(1)
    expect(registered[0]!.id).toBe('dsh-link')
  })

  it('materialises a Cordis client plugin that only injects slots', () => {
    expect(plugin.name).toBe('dsh-link')
    expect(plugin.inject).toEqual(['slots'])
    expect(typeof plugin.apply).toBe('function')
  })
})

describe('pure card logic', () => {
  const now = Date.UTC(2026, 11, 10, 0, 0, 0)

  it('labels every plugin state in Chinese', () => {
    const label = plugin.__test.stateLabel as (state: string) => string
    expect(label('unbound')).toBe('未绑定')
    expect(label('ready')).toBe('已就绪')
    expect(label('mystery')).toBe('mystery')
  })

  it('explains every degradation reason, including config_error', () => {
    const text = plugin.__test.degradationText as (list: string[]) => string
    expect(text([])).toBe('无')
    expect(text(['no_ipv6', 'config_error'])).toContain('IPv6')
    expect(text(['config_error'])).toContain('配置')
    expect(text(['revoked'])).toContain('撤销')
  })

  it('renders the certificate expiry with the remaining days', () => {
    const text = plugin.__test.certificateText as (cert: unknown, nowMs: number) => string
    expect(text(null, now)).toBe('未签发')
    const future = new Date(now + 5 * 86_400_000).toISOString()
    expect(text({ notAfter: future }, now)).toContain('剩余 5 天')
    expect(text({ notAfter: new Date(now - 1_000).toISOString() }, now)).toContain('已过期')
  })

  it('shows the public URL, falling back to the raw address', () => {
    const text = plugin.__test.addressText as (snapshot: unknown) => string
    expect(text(null)).toBe('—')
    expect(text({ publicUrl: 'https://[::1]:3080/' })).toBe('https://[::1]:3080/')
    expect(text({ address: '2a01::1', port: 3080 })).toBe('https://[2a01::1]:3080')
    expect(text({ address: null, port: 3080 })).toBe('—')
  })

  it('summarises the six status lines the card shows', () => {
    const rows = plugin.__test.summaryRows as (snapshot: unknown, nowMs: number) => Array<{ label: string; value: string }>
    const summary = rows(
      {
        state: 'ready',
        host: { fqdn: 'abc123.dsh.example.com' },
        publicUrl: 'https://[::1]:3080/',
        certificate: { notAfter: new Date(now + 86_400_000).toISOString() },
        degradation: [],
        caFingerprint: 'AB:CD:EF:01:23:45:67:89',
      },
      now,
    )
    expect(summary.map((row) => row.label)).toEqual([
      '绑定状态',
      '子域名',
      '访问地址',
      '证书',
      'CA 指纹',
      '降级原因',
    ])
    expect(summary[0]!.value).toBe('已就绪')
    expect(summary[1]!.value).toBe('abc123.dsh.example.com')
    expect(summary[3]!.value).toContain('剩余 1 天')
    // §15.4: the root certificate fingerprint the phone has to trust.
    expect(summary[4]!.value).toBe('AB:CD:EF:01:23:45:67:89')
    expect(summary[5]!.value).toBe('无')
  })

  it('treats only an unexpired host code as actionable', () => {
    const active = plugin.__test.hostCodeActive as (code: unknown, nowMs: number) => boolean
    expect(active(null, now)).toBe(false)
    expect(active({ hostCode: 'ABCD2345', expiresAt: new Date(now + 60_000).toISOString() }, now)).toBe(true)
    expect(active({ hostCode: 'ABCD2345', expiresAt: new Date(now - 60_000).toISOString() }, now)).toBe(false)
  })

  it('carries the server-enforced confirmation for revokeAllDevices (§13.2)', () => {
    const payloads = plugin.__test.CONFIRM_PAYLOADS as Record<string, unknown>
    expect(payloads.revokeAllDevices).toEqual({ confirm: true })
    expect(Object.keys(payloads)).toEqual(['revokeAllDevices'])
  })

  it('translates the fixed error codes the Host answers', () => {
    const messages = plugin.__test.MESSAGES as Record<string, string>
    // Every code the Host can emit a fixed message for must render in Chinese.
    for (const code of ['forbidden', 'invalid_body', 'confirm_required', 'not_bound', 'internal']) {
      expect(messages[code]).toBeTruthy()
    }
    expect(messages.forbidden).toContain('owner')
  })
})

describe('shallow render', () => {
  it('renders the title, the waiting hint and the method-II limit without a DOM', () => {
    const card = (plugin.__test.DshLinkCard as () => unknown)()
    const text = textOf(card)
    expect(text).toContain('远程访问')
    expect(text).toContain('正在读取状态')
    expect(text).toContain('方案 II 限制')
  })
})

describe('slot registration', () => {
  it('mounts exactly one entry into settings.remoteConnection.extensions', () => {
    const injected: string[] = []
    const registeredSlots: Array<{ name: string; id?: string; component: unknown }> = []
    const effects: string[] = []
    const ctx = {
      effect: (body: () => unknown, label: string) => {
        effects.push(label)
        const teardown = body()
        return async () => {
          if (typeof teardown === 'function') await (teardown as () => void)()
        }
      },
      slots: {
        inject: (name: string, factory: () => unknown) => {
          injected.push(name)
          return factory()
        },
        register: (options: { name: string; id?: string }, component: unknown) => {
          registeredSlots.push({ ...options, component })
          return () => undefined
        },
      },
    }
    plugin.apply(ctx)
    expect(injected).toEqual(['settings.remoteConnection.extensions'])
    expect(registeredSlots).toHaveLength(1)
    expect(registeredSlots[0]).toMatchObject({ name: 'settings.remoteConnection.extensions', id: 'dsh-link' })
    expect(registeredSlots[0]!.component).toBe(plugin.__test.DshLinkCard)
    expect(effects).toEqual(['dsh-link: settings card'])
  })

  it('does nothing when the context exposes no slots service', () => {
    expect(() => plugin.apply({})).not.toThrow()
  })
})

describe('root certificate install block (§15.4)', () => {
  const snapshotNow = Date.UTC(2026, 11, 10, 0, 0, 0)
  const snapshot = {
    state: 'ready',
    host: { fqdn: 'abcd12.dsh.example.test' },
    address: '2a01::1',
    port: 8443,
    publicUrl: 'https://[2a01::1]:8443/',
    certificate: { notAfter: new Date(snapshotNow + 5 * 86_400_000).toISOString() },
    degradation: [],
    caFingerprint: 'AB:CD:EF:01:23:45:67:89',
    caDownloadUrl: 'https://api.example.test/v1/hosts/host-1/ca.pem',
  }

  it('shows the CA fingerprint and falls back to 未签发', () => {
    const text = plugin.__test.caFingerprintText as (value: unknown) => string
    expect(text(snapshot)).toBe('AB:CD:EF:01:23:45:67:89')
    expect(text({ caFingerprint: null })).toBe('未签发')
    expect(text({})).toBe('未签发')
    expect(text(null)).toBe('未签发')
  })

  it('only offers the download when the host reported a CA URL', () => {
    const hint = plugin.__test.caInstallHint as (value: unknown) => Record<string, string> | null
    expect(hint(null)).toBeNull()
    expect(hint({ caDownloadUrl: null })).toBeNull()
    expect(hint({ caDownloadUrl: '' })).toBeNull()

    const install = hint(snapshot)
    expect(install?.url).toBe(snapshot.caDownloadUrl)
    // §15.4: the two platform steps the user has to follow by hand.
    expect(install?.ios).toContain('设置 → 通用 → 关于本机 → 证书信任设置')
    expect(install?.ios).toContain('完全信任')
    expect(install?.android).toContain('VPN 和应用')
  })

  it('renders DOM nodes with a download link and no inline handlers', () => {
    const hint = (plugin.__test.caInstallHint as (value: unknown) => Record<string, string>)(snapshot)
    const block = (plugin.__test.RootCertificateBlock as (props: unknown) => unknown)(hint)
    const nodes = collectNodes(block)

    const text = textOf(block)
    expect(text).toContain('安装根证书')
    expect(text).toContain('证书信任设置')
    expect(text).toContain('VPN 和应用')

    const anchor = nodes.find((node) => node.type === 'a')
    expect(anchor?.props.href).toBe(snapshot.caDownloadUrl)
    expect(anchor?.props.download).toBe('ca.pem')

    // CSP is `script-src 'self'` with no `unsafe-inline`: an inline handler or an
    // injected HTML string would be refused (or would drop the click target).
    for (const node of nodes) {
      for (const key of Object.keys(node.props)) {
        expect(key.startsWith('on'), `${String(node.type)} carries inline handler ${key}`).toBe(false)
      }
      expect(node.props.dangerouslySetInnerHTML).toBeUndefined()
    }
  })

  it('renders the CA row and the install block for a bound snapshot', () => {
    const original = fakeReact.useState
    fakeReact.useState = (initial: unknown) => {
      if (initial !== null && typeof initial === 'object' && 'loading' in initial) {
        return [{ loading: false, error: null, snapshot }, () => undefined]
      }
      return [initial, () => undefined]
    }
    try {
      const card = (plugin.__test.DshLinkCard as () => unknown)()
      const nodes = collectNodes(card)
      const fields = nodes.filter((node) => typeof node.props.label === 'string')
      const field = (label: string): unknown => fields.find((node) => node.props.label === label)?.props.value

      expect(fields.map((node) => String(node.props.label))).toContain('CA 指纹')
      expect(field('CA 指纹')).toBe('AB:CD:EF:01:23:45:67:89')
      expect(field('访问地址')).toBe('https://[2a01::1]:8443/')

      const install = nodes.find((node) => node.type === plugin.__test.RootCertificateBlock)
      expect(install?.props.url).toBe(snapshot.caDownloadUrl)
      expect(install?.props.ios).toContain('证书信任设置')
    } finally {
      fakeReact.useState = original
    }
  })
})

describe('alternate launch link block (§16.3)', () => {
  const bootstrapUrl = `https://api.example.test/app/#bootstrap=host-1.${'A'.repeat(43)}`

  it('only renders a fragment-carried bootstrap URL', () => {
    const read = plugin.__test.bootstrapUrl as (value: unknown) => string | null
    expect(read(null)).toBeNull()
    expect(read({})).toBeNull()
    expect(read({ bootstrapUrl: '' })).toBeNull()
    // A query-string token must never be rendered (it would reach server logs).
    expect(read({ bootstrapUrl: 'https://api.example.test/app/?bootstrap=host-1.tok' })).toBeNull()
    expect(read({ bootstrapUrl })).toBe(bootstrapUrl)
  })

  it('shows the waiting hint until DSH produces a launch token', () => {
    const block = (plugin.__test.BootstrapBlock as (props: unknown) => unknown)({ url: null })
    const text = textOf(block)
    expect(text).toContain('备用启动链接')
    expect(text).toContain('等待 DSH 启动链接…')
    const anchors = collectNodes(block).filter((node) => node.type === 'a')
    expect(anchors).toHaveLength(0)
  })

  it('renders the link plus a copy button using React props only (CSP-safe)', () => {
    const block = (plugin.__test.BootstrapBlock as (props: unknown) => unknown)({ url: bootstrapUrl })
    const nodes = collectNodes(block)
    const text = textOf(block)

    expect(text).toContain('备用启动链接')
    const anchor = nodes.find((node) => node.type === 'a')
    expect(anchor?.props.href).toBe(bootstrapUrl)
    expect(String(anchor?.children)).toContain('#bootstrap=')

    const button = nodes.find((node) => node.type === 'button')
    expect(button).toBeDefined()
    expect(String(button?.children)).toContain('复制')

    for (const node of nodes) {
      expect(node.props.dangerouslySetInnerHTML).toBeUndefined()
      // Lowercase DOM attribute handlers (`onclick=`) would be inline scripts;
      // React's `onClick` prop is a listener, not an attribute.
      expect(Object.keys(node.props)).not.toContain('onclick')
    }
  })

  it('renders the block for a bound snapshot', () => {
    const snapshot = {
      state: 'ready',
      host: { fqdn: 'abcd12.dsh.example.test' },
      publicUrl: 'https://[2a01::1]:8443/',
      certificate: { notAfter: new Date(Date.UTC(2027, 0, 1)).toISOString() },
      degradation: [],
      caFingerprint: 'AB:CD:EF:01:23:45:67:89',
      caDownloadUrl: null,
      bootstrapUrl,
    }
    const original = fakeReact.useState
    fakeReact.useState = (initial: unknown) => {
      if (initial !== null && typeof initial === 'object' && 'loading' in initial) {
        return [{ loading: false, error: null, snapshot }, () => undefined]
      }
      return [initial, () => undefined]
    }
    try {
      const card = (plugin.__test.DshLinkCard as () => unknown)()
      const nodes = collectNodes(card)
      const block = nodes.find((node) => node.type === plugin.__test.BootstrapBlock)
      expect(block?.props.url).toBe(bootstrapUrl)
    } finally {
      fakeReact.useState = original
    }
  })
})

describe('QR code rendering and bind URL normalisation', () => {
  it('normalises bare /bind URLs to /app/bind while preserving query strings', () => {
    const normalize = plugin.__test.normalizeBindUri as (raw: string) => string
    expect(normalize('https://api.example.test/bind?code=ABW7O66B')).toBe(
      'https://api.example.test/app/bind?code=ABW7O66B',
    )
    expect(normalize('https://api.example.test/app/bind?code=ABW7O66B')).toBe(
      'https://api.example.test/app/bind?code=ABW7O66B',
    )
    expect(normalize('')).toBe('')
  })

  it('encodes both host-bind and bootstrap URLs into valid square QR matrices', () => {
    const encode = plugin.__test.encodeQrMatrix as (text: string) => boolean[][] | null
    const bindMatrix = encode('https://api.example.test/app/bind?code=ABW7O66B')
    expect(bindMatrix).not.toBeNull()
    expect(bindMatrix!.length).toBeGreaterThanOrEqual(21)
    expect(bindMatrix![0]!.length).toBe(bindMatrix!.length)

    const bootMatrix = encode(`https://api.example.test/app/#bootstrap=11111111-2222-3333-4444-555555555555.${'A'.repeat(43)}`)
    expect(bootMatrix).not.toBeNull()
    expect(bootMatrix!.length).toBeGreaterThanOrEqual(45)
    expect(bootMatrix![0]!.length).toBe(bootMatrix!.length)
  })

  it('renders a CSP-safe SVG element for QrCodeSvg', () => {
    const QrCodeSvg = plugin.__test.QrCodeSvg as (props: unknown) => unknown
    const el = QrCodeSvg({ value: 'https://api.example.test/app/bind?code=ABW7O66B', size: 196 })
    const nodes = collectNodes(el)
    const svg = nodes.find((node) => node.type === 'svg')
    const path = nodes.find((node) => node.type === 'path')
    expect(svg).toBeDefined()
    expect(svg?.props.width).toBe(196)
    expect(path).toBeDefined()
    expect(typeof path?.props.d).toBe('string')
    expect((path?.props.d as string).length).toBeGreaterThan(100)
    for (const node of nodes) {
      expect(node.props.dangerouslySetInnerHTML).toBeUndefined()
    }
  })
})
