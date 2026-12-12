import { describe, expect, it } from 'vitest'

import type { HostCodeLookupResponse, HostCodeStatus } from '@dsh-link/shared'

import type { HostCodeLookupView } from '../src/api.ts'
import {
  bindReducer,
  bindViewMessage,
  initialBindState,
  isBindBusy,
  viewForStatus,
} from '../src/bind-flow.ts'
import {
  certificateSummary,
  daysUntil,
  formatDate,
  formatDateTime,
  formatRemaining,
  lastSeenSummary,
  probeReasonLabel,
  probeSummary,
} from '../src/format.ts'
import {
  INVITE_INPUT_MESSAGES,
  initialInviteState,
  inviteReducer,
  isInviteBusy,
  normalizeInviteInput,
} from '../src/invite-flow.ts'

const CODE_ID = '33333333-3333-4333-8333-333333333333'
const HOST_ID = '11111111-1111-4111-8111-111111111111'
const ISO = '2026-12-10T12:00:00.000Z'

describe('normalizeInviteInput', () => {
  it('rejects empty input', () => {
    expect(normalizeInviteInput('   ')).toEqual({ ok: false, error: 'empty' })
  })

  it('rejects the wrong length and characters outside the alphabet', () => {
    expect(normalizeInviteInput('ABC')).toEqual({ ok: false, error: 'format' })
    expect(normalizeInviteInput('0O1I'.repeat(10))).toEqual({ ok: false, error: 'format' })
  })

  it('normalizes case, separators and confusables using the shared rules', () => {
    const result = normalizeInviteInput(' 2345 6789 abcdefgh jklmnopqrs ')
    expect(result).toEqual({ ok: true, code: '23456789ABCDEFGHJKLMNOPQRS' })

    const confusables = normalizeInviteInput('iiiiiiiiiiiiiiiiiiiiiiiiii')
    expect(confusables).toEqual({ ok: true, code: 'LLLLLLLLLLLLLLLLLLLLLLLLLL' })
  })

  it('exposes Chinese messages for every validation error', () => {
    expect(INVITE_INPUT_MESSAGES.empty).toContain('邀请码')
    expect(INVITE_INPUT_MESSAGES.format).toContain('26')
  })
})

describe('inviteReducer', () => {
  it('runs submit → progress → done', () => {
    let state = initialInviteState()
    expect(isInviteBusy(state)).toBe(false)

    state = inviteReducer(state, { type: 'submit' })
    expect(state.step).toBe('redeeming')
    expect(isInviteBusy(state)).toBe(true)

    state = inviteReducer(state, { type: 'progress', step: 'passkey', message: '正在创建 Passkey…' })
    expect(state).toEqual({ step: 'passkey', message: '正在创建 Passkey…' })

    state = inviteReducer(state, { type: 'progress', step: 'saving-codes' })
    expect(state.step).toBe('saving-codes')

    state = inviteReducer(state, { type: 'done' })
    expect(state.step).toBe('done')
    expect(isInviteBusy(state)).toBe(false)
  })

  it('ignores a second submit while busy and records failures', () => {
    let state = inviteReducer(initialInviteState(), { type: 'submit' })
    state = inviteReducer(state, { type: 'submit' })
    expect(state.step).toBe('redeeming')

    state = inviteReducer(state, { type: 'failed', message: '邀请码无效' })
    expect(state).toEqual({ step: 'error', message: '邀请码无效' })

    state = inviteReducer(state, { type: 'submit' })
    expect(state.step).toBe('redeeming')
  })

  it('resets back to idle and ignores progress while idle', () => {
    let state = inviteReducer(initialInviteState(), {
      type: 'progress',
      step: 'passkey',
    })
    expect(state.step).toBe('idle')

    state = inviteReducer(inviteReducer(initialInviteState(), { type: 'submit' }), { type: 'reset' })
    expect(state).toEqual({ step: 'idle' })
  })
})

describe('bind flow', () => {
  const info = (status: HostCodeStatus): HostCodeLookupView => ({
    codeId: CODE_ID,
    hostName: '我的 Mac',
    expiresAt: ISO,
    status,
    sourceIp: '203.0.113.10',
  })

  it('maps every host-code status onto a distinct view', () => {
    expect(viewForStatus('pending')).toBe('confirm')
    expect(viewForStatus('denied')).toBe('denied')
    expect(viewForStatus('expired')).toBe('expired')
    expect(viewForStatus('approved')).toBe('used')
    expect(viewForStatus('claimed')).toBe('used')
  })

  it('looks up a pending code and approves it', () => {
    let state = initialBindState('7K3M9Q2A')
    state = bindReducer(state, { type: 'lookup-result', info: info('pending') })
    expect(state.view).toBe('confirm')
    expect(state.info?.sourceIp).toBe('203.0.113.10')

    state = bindReducer(state, { type: 'approve-start' })
    expect(state.view).toBe('approving')
    expect(isBindBusy(state.view)).toBe(true)

    state = bindReducer(state, {
      type: 'approve-result',
      result: { hostId: HOST_ID, subdomain: 'abcdef', fqdn: 'abcdef.dsh.example.com' },
    })
    expect(state.view).toBe('approved')
    expect(state.result?.fqdn).toBe('abcdef.dsh.example.com')
    expect(isBindBusy(state.view)).toBe(false)
  })

  it('returns to confirm with a message when approval fails', () => {
    let state = bindReducer(initialBindState('7K3M9Q2A'), {
      type: 'lookup-result',
      info: info('pending'),
    })
    state = bindReducer(state, { type: 'approve-start' })
    state = bindReducer(state, { type: 'approve-failed', message: '操作冲突' })

    expect(state.view).toBe('confirm')
    expect(state.message).toBe('操作冲突')
    expect(state.info?.codeId).toBe(CODE_ID)
  })

  it('handles denied, expired and already-used codes', () => {
    for (const [status, view] of [
      ['denied', 'denied'],
      ['expired', 'expired'],
      ['claimed', 'used'],
    ] as const) {
      const state = bindReducer(initialBindState('7K3M9Q2A'), {
        type: 'lookup-result',
        info: info(status),
      })
      expect(state.view).toBe(view)
      expect(state.info?.status).toBe(status)
      expect(bindViewMessage(view).length).toBeGreaterThan(0)
    }
  })

  it('keeps an invalid code in its own state and retries lookup', () => {
    let state = bindReducer(initialBindState('bad code!'), { type: 'invalid-code' })
    expect(state.view).toBe('invalid-code')
    expect(state.rawCode).toBe('bad code!')

    state = bindReducer(state, { type: 'retry' })
    expect(state.view).toBe('loading')
    expect(state.rawCode).toBe('bad code!')

    const empty = bindReducer(initialBindState(''), { type: 'retry' })
    expect(empty.view).toBe('invalid-code')
  })

  it('requires login without losing the scanned code', () => {
    const state = bindReducer(initialBindState('7K3M9Q2A'), {
      type: 'login-required',
      rawCode: '7K3M9Q2A',
    })
    expect(state.view).toBe('login-required')
    expect(state.rawCode).toBe('7K3M9Q2A')
  })

  it('turns a lookup failure into a retryable error view', () => {
    const state = bindReducer(initialBindState('7K3M9Q2A'), {
      type: 'lookup-failed',
      message: '网络不可用',
    })
    expect(state.view).toBe('error')
    expect(state.message).toBe('网络不可用')
    expect(bindViewMessage('error')).toContain('失败')
  })
})

describe('formatting', () => {
  const now = Date.parse('2026-12-01T00:00:00.000Z')

  it('formats a short-lived code countdown and expiry', () => {
    expect(formatRemaining('2026-12-10T12:03:28.000Z', Date.parse('2026-12-10T12:02:00.000Z'))).toBe(
      '1:28',
    )
    expect(formatRemaining('2026-12-10T12:00:00.000Z', Date.parse('2026-12-10T12:00:01.000Z'))).toBe(
      '已过期',
    )
    expect(formatRemaining('2026-12-10T15:00:00.000Z', Date.parse('2026-12-10T12:00:00.000Z'))).toBe(
      '3 小时 0 分',
    )
  })

  it('formats dates and date-times', () => {
    expect(formatDate('2026-12-10T12:00:00.000Z')).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    expect(formatDateTime('2026-12-10T12:00:00.000Z')).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/)
    expect(formatDateTime(null)).toBe('')
  })

  it('reports certificate levels with Chinese text', () => {
    expect(daysUntil('2026-12-03T00:00:00.000Z', now)).toBe(2)
    expect(certificateSummary(null, now)).toEqual({ level: 'unknown', text: '证书到期时间未知' })
    expect(certificateSummary('2026-11-01T00:00:00.000Z', now).level).toBe('expired')
    expect(certificateSummary('2026-12-10T00:00:00.000Z', now).level).toBe('soon')
    const fresh = certificateSummary('2027-06-01T00:00:00.000Z', now)
    expect(fresh.level).toBe('ok')
    expect(fresh.text).toContain('证书到期')
  })

  it('summarizes last-seen and probe results', () => {
    expect(lastSeenSummary(true, ISO)).toContain('在线')
    expect(lastSeenSummary(false, null)).toContain('尚未上报')
    expect(lastSeenSummary(false, ISO)).toContain('最后在线')

    expect(probeSummary(null)).toBe('暂无探测结果')
    expect(
      probeSummary({
        status: 'reachable',
        latencyMs: 42.4,
        checkedAt: ISO,
        source: 'prober',
      }),
    ).toBe('服务器探测：可达（42 毫秒）')
    expect(
      probeSummary({
        status: 'unreachable',
        reason: 'refused',
        checkedAt: ISO,
        source: 'phone',
      }),
    ).toBe('手机自检：不可达（连接被拒绝）')
    expect(probeSummary({ status: 'unavailable', checkedAt: ISO, source: 'prober' })).toBe(
      '服务器探测：暂时不可用',
    )
    expect(probeReasonLabel('tls')).toContain('TLS')
  })
})

describe('bind view messages', () => {
  it('has Chinese text for every view', () => {
    for (const view of [
      'invalid-code',
      'login-required',
      'loading',
      'confirm',
      'approving',
      'approved',
      'denied',
      'expired',
      'used',
      'error',
    ] as const) {
      expect(bindViewMessage(view).length).toBeGreaterThan(0)
    }
  })
})

describe('HostCodeLookupResponse type usage', () => {
  it('keeps the view assignable to the contract lookup response', () => {
    const lookup: HostCodeLookupResponse = {
      codeId: CODE_ID,
      hostName: null,
      expiresAt: ISO,
      status: 'pending',
    }
    expect(bindReducer(initialBindState('7K3M9Q2A'), { type: 'lookup-result', info: lookup }).view).toBe(
      'confirm',
    )
  })
})
