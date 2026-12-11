import type { Classification, Confidence, Severity } from '../types'

export function formatDate(iso: string): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export const classificationStyles: Record<Classification, string> = {
  Safe: 'bg-emerald-500/12 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300',
  Suspicious: 'bg-amber-500/12 text-amber-700 ring-amber-500/30 dark:text-amber-300',
  Malicious: 'bg-red-500/12 text-red-700 ring-red-500/30 dark:text-red-300',
  Unknown: 'bg-slate-500/12 text-slate-600 ring-slate-400/30 dark:text-slate-300',
}

export const classificationDot: Record<Classification, string> = {
  Safe: 'bg-emerald-500',
  Suspicious: 'bg-amber-500',
  Malicious: 'bg-red-500',
  Unknown: 'bg-slate-400',
}

export const severityStyles: Record<Severity, string> = {
  info: 'bg-sky-500/10 text-sky-700 ring-sky-500/25 dark:text-sky-300',
  low: 'bg-teal-500/10 text-teal-700 ring-teal-500/25 dark:text-teal-300',
  medium: 'bg-amber-500/12 text-amber-700 ring-amber-500/30 dark:text-amber-300',
  high: 'bg-orange-500/12 text-orange-700 ring-orange-500/30 dark:text-orange-300',
  critical: 'bg-red-500/12 text-red-700 ring-red-500/30 dark:text-red-300',
}

export const riskColor = (score: number): string => {
  if (score >= 75) return '#ef4444'
  if (score >= 35) return '#f59e0b'
  if (score >= 15) return '#14b8a6'
  return '#10b981'
}

export const confidenceLabel: Record<Confidence, string> = {
  high: 'High confidence',
  medium: 'Medium confidence',
  low: 'Low confidence',
}

export function truncate(value: string, length = 120): string {
  return value.length > length ? `${value.slice(0, length)}…` : value
}
