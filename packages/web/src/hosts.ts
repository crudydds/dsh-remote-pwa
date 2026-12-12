/**
 * `hosts.html` — phones' bound-host list.
 *
 * Opening a host normally uses `https://[<ipv6>]:<port>/`. When the host's
 * address changed since the last visit (or the session was rejected), the
 * cookie minted for the old authority is invalid; if this device saved a launch
 * token, the phone re-opens the host with `?token=…` so the host mints a fresh
 * cookie without asking the owner again (§16.0/§16.4).
 */
import { createApiClient, describeError, type HostSummaryView } from './api.js'
import { createBootstrapFlow, type BootstrapFlow } from './bootstrap-flow.js'
import { resolveHostOpenUrl, SessionState } from './bootstrap-page.js'
import { certificateSummary, lastSeenSummary, probeSummary } from './format.js'
import { hostCardModel } from './host-view.js'
import { byId, clearChildren, createElement, createLink, setBusy, setText, showOnly } from './ui.js'

const api = createApiClient()

const viewBooting = byId('view-booting')
const viewLoginRequired = byId('view-login-required')
const viewError = byId('view-error')
const viewEmpty = byId('view-empty')
const viewList = byId('view-list')
const views = [viewBooting, viewLoginRequired, viewError, viewEmpty, viewList] as const

const hostList = byId('host-list')
const errorText = byId('error-text')
const retryButton = byId<HTMLButtonElement>('retry-button')
const refreshButton = byId<HTMLButtonElement>('refresh-button')

/**
 * Remember the address each host was last opened with (§16.4).
 */
const ADDRESS_MEMORY_KEY = 'dsh-link:host-addresses'

/**
 * Whether the session was rejected (401) while this page was open.
 *
 * The DSH session cookie of a host lives on the host's own origin, so this
 * page cannot observe it. The dsh-link API session is the one session it *can*
 * observe: when the API answers 401 the phone knows its stored state is stale
 * and the next open of a host must carry a fresh launch token (§16.4).
 */
const session = new SessionState()

/** Remember a 401 so the next open URL carries the recovery signal. */
function noteUnauthorized(error: unknown): boolean {
  return session.noteUnauthorized(error)
}

interface HostAddressMemoryEntry {
  readonly ipv6: string | null
}

function readAddressMemory(): Record<string, HostAddressMemoryEntry> {
  try {
    const raw = localStorage.getItem(ADDRESS_MEMORY_KEY)
    if (raw === null) return {}
    const parsed = JSON.parse(raw) as unknown
    if (typeof parsed !== 'object' || parsed === null) return {}
    const entries: Record<string, HostAddressMemoryEntry> = {}
    for (const [key, value] of Object.entries(parsed)) {
      if (typeof value !== 'object' || value === null) continue
      const ipv6 = (value as { ipv6?: unknown }).ipv6
      entries[key] = { ipv6: typeof ipv6 === 'string' ? ipv6 : null }
    }
    return entries
  } catch {
    // Private-mode Safari can refuse storage; the feature then just stays off.
    return {}
  }
}

function writeAddressMemory(entries: Record<string, HostAddressMemoryEntry>): void {
  try {
    localStorage.setItem(ADDRESS_MEMORY_KEY, JSON.stringify(entries))
  } catch {
    // Ignore: the recovery feature degrades to the plain open.
  }
}

async function hostCard(
  host: HostSummaryView,
  now: number,
  openUrl: string | null,
): Promise<HTMLLIElement> {
  const model = hostCardModel(host)
  const item = createElement('li', { className: 'host-card' })
  // `fqdn` is only the display name now (§15.1); the phone dials the IPv6 address.
  item.appendChild(createElement('h2', { text: model.title }))

  const status = createElement('p', {
    className: host.online ? 'badge badge-online' : 'badge badge-offline',
    text: lastSeenSummary(host.online, host.lastSeenAt),
  })
  item.appendChild(status)

  const certificate = certificateSummary(host.certNotAfter, now)
  item.appendChild(createElement('p', { className: 'meta', text: certificate.text }))
  item.appendChild(createElement('p', { className: 'meta', text: probeSummary(host.probe) }))
  item.appendChild(createElement('p', { className: 'meta address', text: model.addressText }))
  if (model.portText !== '') {
    item.appendChild(createElement('p', { className: 'meta', text: model.portText }))
  }

  const actions = createElement('div', { className: 'button-row' })
  if (openUrl !== null) {
    const open = createLink('打开 DSH', openUrl, 'button primary')
    open.target = '_blank'
    open.rel = 'noopener noreferrer'
    open.addEventListener('click', () => {
      rememberAddress(host)
    })
    actions.appendChild(open)
  }
  actions.appendChild(createLink('详情与自检', model.detailUrl, 'button secondary'))
  item.appendChild(actions)
  return item
}

function rememberAddress(host: HostSummaryView): void {
  const entries = readAddressMemory()
  entries[host.hostId] = { ipv6: host.ipv6 }
  writeAddressMemory(entries)
}

async function renderHosts(
  hosts: readonly HostSummaryView[],
  bootstrap: BootstrapFlow | null,
): Promise<void> {
  clearChildren(hostList)
  if (hosts.length === 0) {
    showOnly(views, viewEmpty)
    return
  }
  const now = Date.now()
  const memory = readAddressMemory()
  for (const host of hosts) {
    const openUrl = await resolveOpenUrl(bootstrap, host, memory)
    hostList.appendChild(await hostCard(host, now, openUrl))
  }
  showOnly(views, viewList)
}

/**
 * Build the URL used to open a host.
 *
 * A plain open is the default. When the host's address changed since the last
 * visit, the phone needs a fresh cookie: if a launch token is stored (or can be
 * recovered from the server after a host restart), the URL carries it
 * (§16.0/§16.4). Every failure falls back to the plain open.
 */
async function resolveOpenUrl(
  bootstrap: BootstrapFlow | null,
  host: HostSummaryView,
  memory: Record<string, HostAddressMemoryEntry>,
): Promise<string | null> {
  return resolveHostOpenUrl(bootstrap, {
    hostId: host.hostId,
    ipv6: host.ipv6,
    port: host.port,
    remembered: memory[host.hostId] ?? null,
    session,
    plainUrl: hostCardModel(host).openUrl,
  })
}

async function load(): Promise<void> {
  showOnly(views, viewBooting)
  setBusy(refreshButton, true, '刷新中…')
  let bootstrap: BootstrapFlow | null = null
  let deviceId = ''
  try {
    const me = await api.getDeviceMe()
    deviceId = me.deviceId
    bootstrap = createBootstrapFlow({ api, deviceId })
  } catch (error) {
    if (noteUnauthorized(error)) {
      showOnly(views, viewLoginRequired)
      return
    }
    setText(errorText, describeError(error))
    showOnly(views, viewError)
    return
  } finally {
    setBusy(refreshButton, false)
  }

  showOnly(views, viewBooting)
  try {
    const hosts = await api.listHosts()
    await renderHosts(hosts, bootstrap)
    // Register the RSA-OAEP public key so the computer can encrypt a fresh
    // launch token for this device after a host restart (§16.4). Failures are
    // silent: the host list must render either way.
    await bootstrap?.ensureBootstrapKey().catch(() => false)
  } catch (error) {
    if (noteUnauthorized(error)) {
      showOnly(views, viewLoginRequired)
      return
    }
    setText(errorText, describeError(error))
    showOnly(views, viewError)
  }
}

refreshButton.addEventListener('click', () => {
  void load()
})
retryButton.addEventListener('click', () => {
  void load()
})

void load()
