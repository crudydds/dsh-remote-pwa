/**
 * Invite-form validation and the registration step machine.
 *
 * Pure: no DOM, no network. The page renders from `InviteState`, which keeps the
 * busy/error behaviour testable without a browser.
 */
import { normalizeInviteCode } from '@dsh-link/shared'

export type InviteInputError = 'empty' | 'format'

export type InviteInputResult =
  | { readonly ok: true; readonly code: string }
  | { readonly ok: false; readonly error: InviteInputError }

/**
 * Normalize user input with the shared alphabet rules (case, separators and the
 * confusables `0/1/i`), then enforce the 26-symbol invite length.
 */
export function normalizeInviteInput(raw: string): InviteInputResult {
  const trimmed = raw.trim()
  if (trimmed === '') return { ok: false, error: 'empty' }
  const canonical = normalizeInviteCode(trimmed)
  if (canonical === null) return { ok: false, error: 'format' }
  return { ok: true, code: canonical }
}

export const INVITE_INPUT_MESSAGES: Readonly<Record<InviteInputError, string>> = {
  empty: '请输入邀请码',
  format: '邀请码格式不正确：应为 26 位字母或数字（可以带空格或连字符）',
}

export type InviteStep = 'idle' | 'redeeming' | 'passkey' | 'saving-codes' | 'done' | 'error'

export interface InviteState {
  readonly step: InviteStep
  readonly message?: string
}

export type InviteEvent =
  | { readonly type: 'submit' }
  | { readonly type: 'progress'; readonly step: 'redeeming' | 'passkey' | 'saving-codes'; readonly message?: string }
  | { readonly type: 'done' }
  | { readonly type: 'failed'; readonly message: string }
  | { readonly type: 'reset' }

export function initialInviteState(): InviteState {
  return { step: 'idle' }
}

export function isInviteBusy(state: InviteState): boolean {
  return state.step === 'redeeming' || state.step === 'passkey' || state.step === 'saving-codes'
}

export function inviteReducer(state: InviteState, event: InviteEvent): InviteState {
  switch (event.type) {
    case 'submit':
      if (state.step === 'idle' || state.step === 'error') return { step: 'redeeming' }
      return state
    case 'progress':
      if (!isInviteBusy(state)) return state
      return event.message === undefined ? { step: event.step } : { step: event.step, message: event.message }
    case 'done':
      if (!isInviteBusy(state)) return state
      return { step: 'done' }
    case 'failed':
      if (state.step === 'idle' || state.step === 'done') return state
      return { step: 'error', message: event.message }
    case 'reset':
      return initialInviteState()
  }
}
