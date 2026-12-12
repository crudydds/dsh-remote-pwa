/**
 * `host.html` — host detail: reachability self-check, probe report, unbind, guidance.
 */
import { createApiClient, describeError, isApiError, type HostSummaryView } from './api.js'
import { createBootstrapFlow } from './bootstrap-flow.js'
import { importBootstrapFragment as importBootstrapFragmentInto } from './bootstrap-page.js'
import { BOOTSTRAP_PARSE_MESSAGES, clearBootstrapFragment } from './bootstrap-link.js'
import { certificateSummary, lastSeenSummary, probeSummary } from './format.js'
import { hostDetailModel } from './host-view.js'
import { probeHost } from './probe.js'
import { byId, setBusy, setHidden, setText, showOnly } from './ui.js'

const api = createApiClient()

const viewBooting = byId('view-booting')
const viewLoginRequired = byId('view-login-required')
const viewError = byId('view-error')
const viewDetail = byId('view-detail')
const viewUnbound = byId('view-unbound')
const views = [viewBooting, viewLoginRequired, viewError, viewDetail, viewUnbound] as const

const hostTitle = byId('host-title')
const hostStatus = byId('host-status')
const hostPort = byId('host-port')
const hostAddress = byId('host-address')
const hostCert = byId('host-cert')
const hostProbe = byId('host-probe')
const hostOpen = byId<HTMLAnchorElement>('host-open')
const hostCa = byId('host-ca')
const hostCaLink = byId<HTMLAnchorElement>('host-ca-link')
const probeButton = byId<HTMLButtonElement>('probe-button')
const probeResult = byId('probe-result')
const probeReport = byId('probe-report')
const unbindButton = byId<HTMLButtonElement>('unbind-button')
const unbindCancel = byId<HTMLButtonElement>('unbind-cancel')
const unbindHint = byId('unbind-hint')
const unbindStatus = byId('unbind-status')
const errorText = byId('error-text')
const retryButton = byId<HTMLButtonElement>('retry-button')

const bootstrapSaved = byId('bootstrap-saved')
const bootstrapEmpty = byId('bootstrap-empty')
const bootstrapHint = byId('bootstrap-hint')
const bootstrapStatus = byId('bootstrap-status')
const bootstrapInput = byId<HTMLInputElement>('bootstrap-input')
const bootstrapSaveButton = byId<HTMLButtonElement>('bootstrap-save')
const bootstrapClearButton = byId<HTMLButtonElement>('bootstrap-clear')

const hostId = new URLSearchParams(location.search).get('hostId') ?? ''
const UNBIND_LABEL = '解绑这台主机'
let host: HostSummaryView | null = null
let unbindArmed = false

/** The bootstrap flow needs the device id, which only the server knows. */
type BootstrapFlow = ReturnType<typeof createBootstrapFlow>
let bootstrap: BootstrapFlow | null = null

function showError(message: string): void {
  setText(errorText, message)
  showOnly(views, viewError)
}

/** Show the "token saved" / "no token" half of the bootstrap card. */
function renderBootstrap(hasToken: boolean): void {
  setHidden(bootstrapSaved, !hasToken)
  setHidden(bootstrapEmpty, hasToken)
  setHidden(bootstrapClearButton, !hasToken)
  if (!hasToken) {
    setText(
      bootstrapHint,
      '可以在电脑的 DSH「设置 → 远程连接」里点「备用启动链接」，用手机相机扫码后把链接粘贴到这里。',
    )
  }
}

async function refreshBootstrapState(): Promise<void> {
  if (bootstrap === null) {
    renderBootstrap(false)
    return
  }
  const token = await bootstrap.loadToken(hostId).catch(() => null)
  renderBootstrap(token !== null && token !== '')
}

function renderHost(current: HostSummaryView): void {
  const model = hostDetailModel(current)
  setText(hostTitle, model.title)
  setText(hostStatus, lastSeenSummary(current.online, current.lastSeenAt))
  hostStatus.className = current.online ? 'badge badge-online' : 'badge badge-offline'
  setText(hostPort, model.portText)
  setText(hostAddress, model.addressText)
  setText(hostCert, certificateSummary(current.certNotAfter, Date.now()).text)
  setText(hostProbe, probeSummary(current.probe))

  const reachable = model.openUrl !== null
  setHidden(hostOpen, !reachable)
  hostOpen.href = model.openUrl ?? '#'
  probeButton.disabled = !reachable

  // Root certificate (§15.3/§15.5): only offered once the host uploaded one.
  const hasCa = model.caPemUrl !== null
  setHidden(hostCa, !hasCa)
  if (model.caPemUrl !== null) hostCaLink.href = model.caPemUrl

  setHidden(unbindButton, current.bindingId === undefined)
  setHidden(unbindCancel, true)
  unbindButton.textContent = UNBIND_LABEL
  unbindArmed = false
  setText(
    unbindHint,
    current.bindingId === undefined
      ? '服务端没有返回绑定 ID，暂时无法在这里解绑（契约待补充：GET /v1/devices/me/hosts 缺少 bindingId）。'
      : '解绑只删除服务里的绑定记录，不会让已经登录 DSH 的手机退出登录。',
  )
  setText(unbindStatus, '')
  showOnly(views, viewDetail)
}

/**
 * Load the page.
 *
 * Returns the bootstrap flow when the device is signed in, so the caller can
 * register the public key without relying on the module-level narrowing of
 * `bootstrap` (which TypeScript cannot follow across the `await`).
 */
async function load(): Promise<BootstrapFlow | null> {
  showOnly(views, viewBooting)
  if (hostId === '') {
    showError('链接里缺少主机 ID，请从主机列表进入。')
    return null
  }
  try {
    const me = await api.getDeviceMe()
    bootstrap = createBootstrapFlow({ api, deviceId: me.deviceId })
  } catch (error) {
    if (isApiError(error) && error.status === 401) {
      showOnly(views, viewLoginRequired)
      return null
    }
    showError(describeError(error))
    return null
  }

  showOnly(views, viewBooting)
  try {
    const hosts = await api.listHosts()
    const found = hosts.find((entry) => entry.hostId === hostId)
    if (found === undefined) {
      showError('找不到这台主机，可能已经解绑。')
      return null
    }
    host = found
    renderHost(found)
    await refreshBootstrapState()
  } catch (error) {
    if (isApiError(error) && error.status === 401) {
      showOnly(views, viewLoginRequired)
      return null
    }
    showError(describeError(error))
  }
  return bootstrap
}

async function runProbe(): Promise<void> {
  if (host === null) return
  setBusy(probeButton, true, '正在自检…')
  setText(probeResult, '正在从本机连接主机（最多 8 秒）…')
  setText(probeReport, '')
  try {
    const outcome = await probeHost({ fqdn: host.fqdn, ipv6: host.ipv6, port: host.port })
    if (outcome.status === 'reachable') {
      setText(probeResult, `自检成功：当前网络可以连上这台主机（${String(outcome.latencyMs)} 毫秒）`)
      try {
        await api.reportProbe(host.hostId, { reachable: true, latencyMs: outcome.latencyMs })
        setText(probeReport, '自检结果已上报服务器。')
      } catch (error) {
        setText(probeReport, `自检结果上报失败：${describeError(error)}`)
      }
    } else if (outcome.status === 'timeout') {
      setText(probeResult, '自检超时：8 秒内没有连接成功，当前网络可能不支持 IPv6 直连。')
    } else if (outcome.reason === 'missing_port') {
      setText(probeResult, '主机还没有上报 IPv6 地址或端口，暂时无法自检。')
    } else {
      setText(probeResult, '自检失败：当前网络无法连接这台主机。')
    }
  } catch (error) {
    setText(probeResult, `自检出错：${describeError(error)}`)
  } finally {
    setBusy(probeButton, false)
  }
}

function resetUnbind(): void {
  unbindArmed = false
  unbindButton.textContent = UNBIND_LABEL
  setHidden(unbindCancel, true)
}

async function doUnbind(): Promise<void> {
  if (host === null || host.bindingId === undefined) return
  setBusy(unbindButton, true, '正在解绑…')
  try {
    await api.deleteBinding(host.bindingId)
    showOnly(views, viewUnbound)
  } catch (error) {
    setText(unbindStatus, `解绑失败：${describeError(error)}`)
  } finally {
    setBusy(unbindButton, false)
    resetUnbind()
  }
}

/** Save a pasted bootstrap link (scanned or copied on the computer). */
async function saveBootstrapLink(): Promise<void> {
  if (bootstrap === null) {
    setText(bootstrapStatus, '还没有登录，暂时无法保存启动令牌。')
    return
  }
  const raw = bootstrapInput.value.trim()
  if (raw === '') {
    setText(bootstrapStatus, BOOTSTRAP_PARSE_MESSAGES.empty)
    return
  }
  setBusy(bootstrapSaveButton, true, '正在保存…')
  try {
    const result = await bootstrap.importBootstrapLink(raw)
    if (!result.ok) {
      setText(bootstrapStatus, BOOTSTRAP_PARSE_MESSAGES[result.reason])
      return
    }
    bootstrapInput.value = ''
    setText(bootstrapStatus, '启动令牌已保存，这台主机换地址后可以自动重新登录。')
    await refreshBootstrapState()
  } catch (error) {
    setText(bootstrapStatus, `保存失败：${describeError(error)}`)
  } finally {
    setBusy(bootstrapSaveButton, false)
  }
}

async function clearBootstrapToken(): Promise<void> {
  if (bootstrap === null) return
  setBusy(bootstrapClearButton, true, '正在清除…')
  try {
    await bootstrap.clearToken(hostId)
    setText(bootstrapStatus, '已清除这台主机的启动令牌。')
    await refreshBootstrapState()
  } catch (error) {
    setText(bootstrapStatus, `清除失败：${describeError(error)}`)
  } finally {
    setBusy(bootstrapClearButton, false)
  }
}

unbindButton.addEventListener('click', () => {
  if (host?.bindingId === undefined) return
  if (!unbindArmed) {
    unbindArmed = true
    unbindButton.textContent = '再次点击确认解绑'
    setHidden(unbindCancel, false)
    setText(unbindStatus, '解绑不可撤销，再次点击按钮以确认。')
    return
  }
  void doUnbind()
})
unbindCancel.addEventListener('click', () => {
  setText(unbindStatus, '')
  resetUnbind()
})
probeButton.addEventListener('click', () => {
  void runProbe()
})
retryButton.addEventListener('click', () => {
  void load()
})
bootstrapSaveButton.addEventListener('click', () => {
  void saveBootstrapLink()
})
bootstrapClearButton.addEventListener('click', () => {
  void clearBootstrapToken()
})

/**
 * The QR link may land on any page of the app (§16.3). When the fragment carries
 * a bootstrap payload, store it and remove it from the address bar.
 */
async function importFromFragment(): Promise<void> {
  const fragment = location.hash
  if (!fragment.includes('bootstrap=')) return
  const stored = bootstrap === null ? null : await bootstrap.loadToken(hostId).catch(() => null)
  if (stored !== null && stored !== '') {
    // The current host already has a token: keep the existing one.
    clearBootstrapFragment()
    return
  }
  if (bootstrap !== null) {
    // A blocked IndexedDB rejects here; the rejection must never escape into
    // the window as an unhandled promise rejection (§16.4).
    const outcome = await importBootstrapFragmentInto(bootstrap, fragment)
    clearBootstrapFragment()
    if (outcome.imported) {
      await refreshBootstrapState()
      setText(bootstrapStatus, '启动令牌已保存，这台主机换地址后可以自动重新登录。')
      return
    }
    setText(bootstrapStatus, outcome.message)
    return
  }
  clearBootstrapFragment()
}

void (async () => {
  const flow = await load()
  await importFromFragment()
  if (flow !== null) {
    // Register the RSA-OAEP public key so the computer can encrypt a fresh
    // token for this device after a restart (§16.4). Failures are silent.
    await flow.ensureBootstrapKey()
  }
})()
