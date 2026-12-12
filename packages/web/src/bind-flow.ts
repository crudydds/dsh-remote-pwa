/**
 * Bind (host-code confirmation) state machine.
 *
 * Pure: the page feeds it lookup/approve results and renders the resulting view.
 * Statuses map to distinct error pages so denied/expired/used are never conflated
 * with a network error.
 */
import type { HostCodeApproveResponse, HostCodeStatus } from '@dsh-link/shared'

import type { HostCodeLookupView } from './api.js'

export type BindView =
  | 'invalid-code'
  | 'login-required'
  | 'loading'
  | 'confirm'
  | 'approving'
  | 'approved'
  | 'denied'
  | 'expired'
  | 'used'
  | 'error'

export interface BindState {
  readonly view: BindView
  readonly rawCode: string
  readonly info?: HostCodeLookupView
  readonly result?: HostCodeApproveResponse
  readonly message?: string
}

export function viewForStatus(status: HostCodeStatus): BindView {
  switch (status) {
    case 'pending':
      return 'confirm'
    case 'denied':
      return 'denied'
    case 'expired':
      return 'expired'
    case 'approved':
    case 'claimed':
      return 'used'
  }
}

export function bindViewMessage(view: BindView): string {
  switch (view) {
    case 'invalid-code':
      return '主机码格式不正确：应为 8 位字母或数字'
    case 'login-required':
      return '确认绑定需要先登录本机'
    case 'loading':
      return '正在查询主机码…'
    case 'confirm':
      return '请确认这台主机是你本人的电脑'
    case 'approving':
      return '正在确认绑定…'
    case 'approved':
      return '绑定成功'
    case 'denied':
      return '你已拒绝这次绑定请求'
    case 'expired':
      return '主机码已过期，请在电脑上重新生成'
    case 'used':
      return '这个主机码已经被使用过了'
    case 'error':
      return '查询主机码失败'
  }
}

export type BindEvent =
  | { readonly type: 'invalid-code'; readonly rawCode?: string }
  | { readonly type: 'login-required'; readonly rawCode?: string }
  | { readonly type: 'lookup-start'; readonly rawCode: string }
  | { readonly type: 'lookup-result'; readonly info: HostCodeLookupView }
  | { readonly type: 'lookup-failed'; readonly message: string }
  | { readonly type: 'approve-start' }
  | { readonly type: 'approve-result'; readonly result: HostCodeApproveResponse }
  | { readonly type: 'approve-failed'; readonly message: string }
  | { readonly type: 'deny-result' }
  | { readonly type: 'deny-failed'; readonly message: string }
  | { readonly type: 'retry' }

export function initialBindState(rawCode: string): BindState {
  return { view: 'loading', rawCode }
}

export function isBindBusy(view: BindView): boolean {
  return view === 'loading' || view === 'approving'
}

export function bindReducer(state: BindState, event: BindEvent): BindState {
  switch (event.type) {
    case 'invalid-code':
      return { view: 'invalid-code', rawCode: event.rawCode ?? state.rawCode }
    case 'login-required':
      return { ...state, view: 'login-required', rawCode: event.rawCode ?? state.rawCode }
    case 'lookup-start':
      return { view: 'loading', rawCode: event.rawCode }
    case 'lookup-result':
      return { view: viewForStatus(event.info.status), rawCode: state.rawCode, info: event.info }
    case 'lookup-failed':
      return { ...state, view: 'error', message: event.message }
    case 'approve-start':
      if (state.view !== 'confirm' || state.info === undefined) return state
      return { ...state, view: 'approving', message: undefined }
    case 'approve-result':
      if (state.view !== 'approving') return state
      return { view: 'approved', rawCode: state.rawCode, info: state.info, result: event.result }
    case 'approve-failed':
      if (state.view !== 'approving') return state
      return { ...state, view: 'confirm', message: event.message }
    case 'deny-result':
      if (state.info === undefined) return state
      return { view: 'denied', rawCode: state.rawCode, info: state.info }
    case 'deny-failed':
      return { ...state, view: 'confirm', message: event.message }
    case 'retry':
      return state.rawCode === '' ? { view: 'invalid-code', rawCode: '' } : { view: 'loading', rawCode: state.rawCode }
  }
}
