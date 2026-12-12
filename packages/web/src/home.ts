/**
 * `index.html` — invite registration, Passkey login, recovery and one-time codes.
 */
import { createApiClient, describeError, isApiError } from './api.js'
import {
  ensureRecoveryCodes,
  loginWithPasskey,
  recoverDeviceWithCode,
  registerDeviceWithInvite,
  type AuthFlowPorts,
} from './auth-flow.js'
import { createBootstrapFlow } from './bootstrap-flow.js'
import {
  importBootstrapFragment as importBootstrapFragmentInto,
  takeBootstrapFragment,
} from './bootstrap-page.js'
import { detectDeviceIdentity } from './device-key.js'
import { formatDateTime } from './format.js'
import {
  INVITE_INPUT_MESSAGES,
  initialInviteState,
  inviteReducer,
  normalizeInviteInput,
  type InviteState,
} from './invite-flow.js'
import { IndexedDbDeviceKeyStore, type StoredDeviceKey } from './key-store.js'
import { createBrowserPasskeyCeremony, passkeySupported } from './passkey.js'
import {
  byId,
  clearBanner,
  clearChildren,
  createElement,
  setBusy,
  setHidden,
  setText,
  showBanner,
  showOnly,
} from './ui.js'

const api = createApiClient()
const store = new IndexedDbDeviceKeyStore()
const ports: AuthFlowPorts = {
  api,
  keys: store,
  ceremony: createBrowserPasskeyCeremony(),
  identity: detectDeviceIdentity(navigator),
}

const viewBooting = byId('view-booting')
const viewUnsupported = byId('view-unsupported')
const viewAuth = byId('view-auth')
const viewCodes = byId('view-codes')
const viewSession = byId('view-session')
const views = [viewBooting, viewUnsupported, viewAuth, viewCodes, viewSession] as const

const unsupportedReason = byId('unsupported-reason')
const paneInvite = byId('pane-invite')
const paneDevice = byId('pane-device')
const recoverBox = byId<HTMLDetailsElement>('recover-box')

const inviteForm = byId<HTMLFormElement>('invite-form')
const inviteCode = byId<HTMLInputElement>('invite-code')
const inviteHint = byId('invite-hint')
const inviteSubmit = byId<HTMLButtonElement>('invite-submit')

const recoverForm = byId<HTMLFormElement>('recover-form')
const recoveryCode = byId<HTMLInputElement>('recovery-code')
const recoverHint = byId('recover-hint')
const recoverSubmit = byId<HTMLButtonElement>('recover-submit')

const deviceSummary = byId('device-summary')
const loginSubmit = byId<HTMLButtonElement>('login-submit')
const loginHint = byId('login-hint')

const sessionSummary = byId('session-summary')
const refreshCodes = byId<HTMLButtonElement>('refresh-codes')

const codesList = byId('codes-list')
const codesConfirm = byId<HTMLInputElement>('codes-confirm')
const codesContinue = byId<HTMLButtonElement>('codes-continue')
const codesHint = byId('codes-hint')

let currentRecord: StoredDeviceKey | null = null
let pendingBind: string | null = null
let inviteState: InviteState = initialInviteState()

function environmentProblem(): string | null {
  const cryptoApi = globalThis.crypto as Crypto | undefined
  if (!cryptoApi || !cryptoApi.subtle) return '此浏览器不支持 WebCrypto，无法生成设备密钥。'
  if (!window.isSecureContext) return '设备密钥只能在安全上下文中使用，请通过 HTTPS 打开本页。'
  if (typeof indexedDB === 'undefined') return '此浏览器不支持 IndexedDB，无法保存设备密钥。'
  if (!passkeySupported()) return '此浏览器不支持 Passkey（WebAuthn）。'
  return null
}

function showAuth(pane: 'invite' | 'device'): void {
  setHidden(paneInvite, pane !== 'invite')
  setHidden(paneDevice, pane !== 'device')
  showOnly(views, viewAuth)
}

function finishLogin(): void {
  if (pendingBind !== null && pendingBind !== '') {
    location.assign(`./bind.html?code=${encodeURIComponent(pendingBind)}`)
    return
  }
  location.assign('./hosts.html')
}

function showCodes(codes: readonly string[], note?: string): void {
  clearChildren(codesList)
  for (const code of codes) {
    codesList.appendChild(createElement('li', { className: 'code', text: code }))
  }
  codesConfirm.checked = false
  codesContinue.disabled = true
  setText(codesHint, note ?? '')
  clearBanner()
  showOnly(views, viewCodes)
}

function showSession(summary: string): void {
  setText(sessionSummary, summary)
  showOnly(views, viewSession)
}

async function submitInvite(): Promise<void> {
  clearBanner()
  const parsed = normalizeInviteInput(inviteCode.value)
  if (!parsed.ok) {
    setText(inviteHint, INVITE_INPUT_MESSAGES[parsed.error])
    inviteCode.focus()
    return
  }
  if (inviteState.step !== 'idle' && inviteState.step !== 'error') return
  inviteState = inviteReducer(inviteState, { type: 'submit' })
  setBusy(inviteSubmit, true, '正在注册…')
  setText(inviteHint, '')
  try {
    const result = await registerDeviceWithInvite(parsed.code, ports, {
      onProgress: (message) => setText(inviteHint, message),
    })
    inviteState = inviteReducer(inviteState, { type: 'done' })
    inviteCode.value = ''
    if (result.recoveryCodes.length > 0) {
      showCodes(result.recoveryCodes)
    } else {
      showSession('本机已注册并完成登录。')
      if (result.warning !== undefined) showBanner(result.warning, 'info')
    }
  } catch (error) {
    inviteState = inviteReducer(inviteState, { type: 'failed', message: describeError(error) })
    setText(inviteHint, describeError(error))
  } finally {
    setBusy(inviteSubmit, false)
  }
}

async function submitLogin(): Promise<void> {
  clearBanner()
  setText(loginHint, '')
  setBusy(loginSubmit, true, '正在登录…')
  try {
    const result = await loginWithPasskey(ports, {
      onProgress: (message) => setText(loginHint, message),
    })
    if (result.passkeyRegistered) {
      const codes = await ensureRecoveryCodes(ports, result.deviceId).catch(() => [] as string[])
      if (codes.length > 0) {
        showCodes(codes, '已为本机创建 Passkey，请保存新的恢复码。')
        return
      }
    }
    finishLogin()
  } catch (error) {
    setText(loginHint, describeError(error))
    if (isApiError(error) && error.status === 401) showAuth('device')
  } finally {
    setBusy(loginSubmit, false)
  }
}

async function submitRecover(): Promise<void> {
  clearBanner()
  const code = recoveryCode.value.trim()
  if (code === '') {
    setText(recoverHint, '请粘贴完整的恢复码')
    recoveryCode.focus()
    return
  }
  setBusy(recoverSubmit, true, '正在恢复…')
  setText(recoverHint, '')
  try {
    const result = await recoverDeviceWithCode(code, ports, {
      onProgress: (message) => setText(recoverHint, message),
    })
    recoveryCode.value = ''
    currentRecord = await store.loadCurrent()
    if (result.recoveryCodes.length > 0) showCodes(result.recoveryCodes)
    else {
      showSession('已用恢复码恢复本机。')
      if (result.warning !== undefined) showBanner(result.warning, 'info')
    }
  } catch (error) {
    setText(recoverHint, describeError(error))
  } finally {
    setBusy(recoverSubmit, false)
  }
}

async function regenerateCodes(): Promise<void> {
  clearBanner()
  if (currentRecord === null) {
    showAuth('device')
    return
  }
  setBusy(refreshCodes, true, '正在获取…')
  try {
    const codes = await ensureRecoveryCodes(ports, currentRecord.deviceId)
    showCodes(codes, '新的恢复码已生成，旧恢复码可能仍然有效，请以本次显示为准。')
  } catch (error) {
    showBanner(describeError(error))
  } finally {
    setBusy(refreshCodes, false)
  }
}

/**
 * The bootstrap payload found in the address bar, if any.
 *
 * It is parsed **before** the authentication branches and the fragment is
 * removed from the URL right away (§16.4): the launch token is a bearer
 * credential and must not stay in the address bar or in the browser history —
 * not even when this page ends up showing the invite screen.
 */
let pendingBootstrapFragment: string | null = null

async function boot(): Promise<void> {
  pendingBind = new URLSearchParams(location.search).get('bind')
  // Take the payload out of the URL first: the fragment is removed even when
  // this page ends up unauthenticated (§16.4).
  pendingBootstrapFragment = takeBootstrapFragment(location)
  const problem = environmentProblem()
  if (problem !== null) {
    setText(unsupportedReason, problem)
    showOnly(views, viewUnsupported)
    return
  }

  try {
    currentRecord = await store.loadCurrent()
  } catch (error) {
    showAuth('invite')
    showBanner(describeError(error))
    return
  }

  if (currentRecord === null) {
    showAuth('invite')
    return
  }

  setText(
    deviceSummary,
    `${currentRecord.deviceName}（${currentRecord.platform}）· 注册于 ${formatDateTime(currentRecord.createdAt)}`,
  )
  try {
    const me = await api.getDeviceMe()
    showSession(`${me.name}（${me.platform}）· 已创建 ${String(me.passkeys)} 个 Passkey`)
    await importBootstrapFragment(me.deviceId)
  } catch (error) {
    showAuth('device')
    if (!(isApiError(error) && error.status === 401)) showBanner(describeError(error))
  }
}

/**
 * The "备用启动链接" QR points at the app root with a `#bootstrap=` fragment
 * (§16.3). Store the token, register the device's public key and show a hint;
 * a malformed payload only produces a hint, never a blocking error page.
 */
async function importBootstrapFragment(deviceId: string): Promise<void> {
  const fragment = pendingBootstrapFragment
  pendingBootstrapFragment = null
  if (fragment === null) return
  const flow = createBootstrapFlow({ api, deviceId })
  const outcome = await importBootstrapFragmentInto(flow, fragment)
  showBanner(outcome.message, outcome.success ? 'success' : 'error')
}

inviteForm.addEventListener('submit', (event) => {
  event.preventDefault()
  void submitInvite()
})
recoverForm.addEventListener('submit', (event) => {
  event.preventDefault()
  void submitRecover()
})
loginSubmit.addEventListener('click', () => {
  void submitLogin()
})
refreshCodes.addEventListener('click', () => {
  void regenerateCodes()
})
codesConfirm.addEventListener('change', () => {
  codesContinue.disabled = !codesConfirm.checked
})
codesContinue.addEventListener('click', () => {
  finishLogin()
})
byId('recover-open-invite').addEventListener('click', () => {
  recoverBox.open = true
  recoveryCode.focus()
})
byId('recover-open-device').addEventListener('click', () => {
  recoverBox.open = true
  recoveryCode.focus()
})
byId('switch-to-invite').addEventListener('click', () => {
  inviteState = initialInviteState()
  setText(inviteHint, '')
  showAuth('invite')
})

void boot()
