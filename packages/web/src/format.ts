/**
 * Chinese display formatting for hosts, probes and expiry times.
 * Pure functions with an injected `now` so they stay deterministic in tests.
 */
import type { ProbeResult } from '@dsh-link/shared'

const DAY_MS = 86_400_000

function pad(value: number): string {
  return String(value).padStart(2, '0')
}

export function formatDate(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

/** `YYYY-MM-DD HH:mm` in the phone's local time; `null` becomes an empty string. */
export function formatDateTime(iso: string | null): string {
  if (iso === null) return ''
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return `${formatDate(iso)} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

/** Countdown text for a short-lived code: `m:ss`, `H 小时 M 分`, or `已过期`. */
export function formatRemaining(expiresAt: string, now: number): string {
  const remainingMs = Date.parse(expiresAt) - now
  if (!Number.isFinite(remainingMs) || remainingMs <= 0) return '已过期'
  const totalSeconds = Math.floor(remainingMs / 1000)
  const hours = Math.floor(totalSeconds / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  const seconds = totalSeconds % 60
  if (hours > 0) return `${String(hours)} 小时 ${String(minutes)} 分`
  return `${String(minutes)}:${pad(seconds)}`
}

/** Whole days between `now` and `iso` (negative once expired). */
export function daysUntil(iso: string, now: number): number {
  const target = Date.parse(iso)
  if (!Number.isFinite(target)) return Number.NaN
  return Math.floor((target - now) / DAY_MS)
}

export type CertificateLevel = 'unknown' | 'ok' | 'soon' | 'expired'

export interface CertificateSummary {
  readonly level: CertificateLevel
  readonly text: string
}

export function certificateSummary(certNotAfter: string | null, now: number): CertificateSummary {
  if (certNotAfter === null) return { level: 'unknown', text: '证书到期时间未知' }
  const days = daysUntil(certNotAfter, now)
  if (Number.isNaN(days)) return { level: 'unknown', text: '证书到期时间未知' }
  if (days < 0) return { level: 'expired', text: `证书已于 ${formatDate(certNotAfter)} 过期` }
  if (days <= 14) {
    return {
      level: 'soon',
      text: `证书将于 ${formatDate(certNotAfter)} 到期（剩余 ${String(days)} 天）`,
    }
  }
  return { level: 'ok', text: `证书到期：${formatDate(certNotAfter)}（剩余 ${String(days)} 天）` }
}

export function lastSeenSummary(online: boolean, lastSeenAt: string | null): string {
  if (online) return lastSeenAt === null ? '在线' : `在线（最近心跳 ${formatDateTime(lastSeenAt)}）`
  if (lastSeenAt === null) return '离线（主机尚未上报过心跳）'
  return `离线（最后在线 ${formatDateTime(lastSeenAt)}）`
}

export function probeReasonLabel(reason: string | undefined): string {
  if (reason === undefined || reason === '') return '未知原因'
  const labels: Readonly<Record<string, string>> = {
    refused: '连接被拒绝',
    timeout: '连接超时',
    tls: 'TLS 或证书错误',
    dns: '域名解析失败',
  }
  return labels[reason] ?? reason
}

export function probeSummary(probe: ProbeResult | null): string {
  if (probe === null) return '暂无探测结果'
  const source = probe.source === 'phone' ? '手机自检' : '服务器探测'
  if (probe.status === 'reachable') {
    const latency =
      probe.latencyMs === undefined ? '' : `（${String(Math.round(probe.latencyMs))} 毫秒）`
    return `${source}：可达${latency}`
  }
  if (probe.status === 'unreachable') {
    const reason = probe.reason === undefined ? '' : `（${probeReasonLabel(probe.reason)}）`
    return `${source}：不可达${reason}`
  }
  return `${source}：暂时不可用`
}
