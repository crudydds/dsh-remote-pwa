/**
 * `bind.html` — scanned host-code confirmation (`/app/bind?code=XXXXXXXX`).
 */
import { normalizeHostCode } from '@dsh-link/shared'

import { createApiClient, describeError, isApiError } from './api.js'
import {
  bindReducer,
  bindViewMessage,
  initialBindState,
  type BindEvent,
  type BindState,
  type BindView,
} from './bind-flow.js'
import { formatDateTime, formatRemaining } from './format.js'
import { byId, clearBanner, setBusy, setText } from './ui.js'

const api = createApiClient()

const viewBooting = byId('view-booting')
const viewInvalid = byId('view-invalid')
const viewLoginRequired = byId('view-login-required')
const viewLoading = byId('view-loading')
const viewConfirm = byId('view-confirm')
const viewApproving = byId('view-approving')
const viewApproved = byId('view-approved')
const viewDenied = byId('view-denied')
const viewExpired = byId('view-expired')
const viewUsed = byId('view-used')
const viewsByView: Readonly<Record<BindView, HTMLElement>> = {
  'invalid-code': viewInvalid,
  'login-required': viewLoginRequired,
  loading: viewLoading,
  confirm: viewConfirm,
  approving: viewApproving,
  approved: viewApproved,
  denied: viewDenied,
  expired: viewExpired,
  used: viewUsed,
  error: byId('view-error'),
}

const invalidInput = byId<HTMLInputElement>('invalid-input')
const invalidHint = byId('invalid-hint')
const invalidSubmit = byId<HTMLButtonElement>('invalid-submit')
const loginLink = byId<HTMLAnchorElement>('login-link')

const confirmHost = byId('confirm-host')
const confirmSource = byId('confirm-source')
const confirmExpires = byId('confirm-expires')
const confirmRemaining = byId('confirm-remaining')
const confirmHint = byId('confirm-hint')
const approveButton = byId<HTMLButtonElement>('approve-button')
const denyButton = byId<HTMLButtonElement>('deny-button')

const approvedFqdn = byId('approved-fqdn')
const errorText = byId('error-text')
const retryButton = byId<HTMLButtonElement>('retry-button')

let state: BindState = initialBindState('')
let countdownTimer: number | undefined

function stopCountdown(): void {
  if (countdownTimer !== undefined) {
    window.clearInterval(countdownTimer)
    countdownTimer = undefined
  }
}

function startCountdown(expiresAt: string): void {
  stopCountdown()
  const update = (): void => {
    const remaining = formatRemaining(expiresAt, Date.now())
    setText(confirmRemaining, remaining === '已过期' ? '已过期' : `剩余 ${remaining}`)
    if (remaining === '已过期') stopCountdown()
  }
  update()
  countdownTimer = window.setInterval(update, 1000)
}

function render(): void {
  stopCountdown()
  viewBooting.hidden = true
  for (const [view, element] of Object.entries(viewsByView)) {
    element.hidden = view !== state.view
  }

  if (state.view === 'confirm') {
    const info = state.info
    if (info !== undefined) {
      setText(confirmHost, info.hostName ?? '未命名主机')
      setText(confirmSource, info.sourceIp ?? '服务器未提供')
      setText(confirmExpires, formatDateTime(info.expiresAt))
      setText(confirmHint, state.message ?? bindViewMessage('confirm'))
      startCountdown(info.expiresAt)
    }
  }
  if (state.view === 'approved') {
    setText(approvedFqdn, state.result?.fqdn ?? '')
  }
  if (state.view === 'error') {
    setText(errorText, state.message ?? bindViewMessage('error'))
  }
  if (state.view === 'login-required') {
    loginLink.href = `./index.html?bind=${encodeURIComponent(state.rawCode)}`
  }
  if (state.view === 'invalid-code') {
    invalidInput.value = state.rawCode
    setText(invalidHint, state.message ?? bindViewMessage('invalid-code'))
  }
}

function dispatch(event: BindEvent): void {
  state = bindReducer(state, event)
  render()
}

async function lookup(code: string): Promise<void> {
  dispatch({ type: 'lookup-start', rawCode: code })
  try {
    const info = await api.lookupHostCode(code)
    dispatch({ type: 'lookup-result', info })
  } catch (error) {
    dispatch({ type: 'lookup-failed', message: describeError(error) })
  }
}

async function boot(): Promise<void> {
  const raw = new URLSearchParams(location.search).get('code') ?? ''
  state = initialBindState(raw)
  render()

  const canonical = normalizeHostCode(raw)
  if (canonical === null) {
    dispatch({ type: 'invalid-code', rawCode: raw })
    return
  }

  try {
    await api.getDeviceMe()
  } catch (error) {
    if (isApiError(error) && error.status === 401) {
      dispatch({ type: 'login-required', rawCode: canonical })
      return
    }
    dispatch({ type: 'lookup-failed', message: describeError(error) })
    return
  }

  await lookup(canonical)
}

async function approve(): Promise<void> {
  if (state.view !== 'confirm' || state.info === undefined) return
  clearBanner()
  dispatch({ type: 'approve-start' })
  setBusy(approveButton, true, '正在确认…')
  try {
    const result = await api.approveHostCode(state.info.codeId)
    dispatch({ type: 'approve-result', result })
  } catch (error) {
    dispatch({ type: 'approve-failed', message: describeError(error) })
  } finally {
    setBusy(approveButton, false)
  }
}

async function deny(): Promise<void> {
  if (state.view !== 'confirm' || state.info === undefined) return
  clearBanner()
  setBusy(denyButton, true, '正在拒绝…')
  try {
    await api.denyHostCode(state.info.codeId)
    dispatch({ type: 'deny-result' })
  } catch (error) {
    dispatch({ type: 'deny-failed', message: describeError(error) })
  } finally {
    setBusy(denyButton, false)
  }
}

approveButton.addEventListener('click', () => {
  void approve()
})
denyButton.addEventListener('click', () => {
  void deny()
})
retryButton.addEventListener('click', () => {
  dispatch({ type: 'retry' })
  if (state.rawCode !== '') void lookup(state.rawCode)
})
invalidSubmit.addEventListener('click', () => {
  const canonical = normalizeHostCode(invalidInput.value)
  if (canonical === null) {
    setText(invalidHint, bindViewMessage('invalid-code'))
    invalidInput.focus()
    return
  }
  location.assign(`./bind.html?code=${encodeURIComponent(canonical)}`)
})

byId('reload-button').addEventListener('click', () => {
  location.reload()
})

void boot()
