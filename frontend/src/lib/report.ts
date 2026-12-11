import type { HistoryItem, Report } from '../types'

export function reportToText(report: Report): string {
  const lines: string[] = []
  const add = (value = '') => lines.push(value)

  add('PHISHGUARD SECURITY REPORT')
  add('='.repeat(58))
  add(`Scan ID:       ${report.id}`)
  add(`Type:          ${report.scan_type}`)
  add(`Timestamp:     ${format(report.created_at)}`)
  add(`Classification:${' '.repeat(2)}${report.classification}`)
  add(`Risk score:    ${report.risk_score}/100`)
  add(`Confidence:    ${report.confidence}`)
  add('')

  if (report.target?.valid) {
    add('TARGET')
    add('-'.repeat(58))
    add(`URL:           ${report.target.url}`)
    add(`Host:          ${report.target.host_ascii}`)
    add(`Registrable:   ${report.target.registrable_domain}`)
    add(`TLD:           ${report.target.suffix}`)
    add(`Scheme / port: ${report.target.scheme} / ${report.target.port ?? 'default'}`)
    add(`Is IP literal: ${report.target.is_ip ? 'yes' : 'no'}`)
    add(`Shortener:     ${report.target.is_shortener ? 'yes' : 'no'}`)
    add('')
  }

  if (report.message) {
    add('MESSAGE')
    add('-'.repeat(58))
    add(`Length:        ${report.message.length} characters`)
    add(`Links found:   ${report.message.extracted_urls.length}`)
    report.message.extracted_urls.forEach((url, i) => add(`  [${i + 1}] ${url}`))
    add('')
  }

  add('EXPLANATION')
  add('-'.repeat(58))
  add(wrap(report.explanation))
  add('')

  add(`INDICATORS (${report.indicators.length})`)
  add('-'.repeat(58))
  if (!report.indicators.length) add('No indicators recorded.')
  report.indicators.forEach((indicator, i) => {
    add(`${i + 1}. [${indicator.severity.toUpperCase()} / ${indicator.source}] ${indicator.title}`)
    add(`   ${wrap(indicator.description, 76).split('\n').join('\n   ')}`)
    if (indicator.evidence) add(`   Evidence: ${truncate(indicator.evidence, 100)}`)
  })
  add('')

  add('THREAT INTELLIGENCE')
  add('-'.repeat(58))
  report.threat_intel.forEach((item) => {
    add(`${item.provider}: ${item.status}${item.cached ? ' (cached)' : ''}`)
    add(`  ${wrap(item.detail, 76).split('\n').join('\n  ')}`)
  })
  add('')

  if (report.network) {
    add('NETWORK / REDIRECTS')
    add('-'.repeat(58))
    add(`Status:        ${report.network.status}`)
    add(`Detail:        ${report.network.detail}`)
    add(`Redirects:     ${report.network.redirect_count}`)
    add(`Final URL:     ${report.network.final_url || '—'}`)
    if (report.network.resolved_ips.length) add(`Resolved IPs:  ${report.network.resolved_ips.join(', ')}`)
    add('')
  }

  add('CHECKS PERFORMED')
  add('-'.repeat(58))
  report.checks_performed.forEach((check) => add(`- ${check}`))
  add('')
  add('CHECKS UNAVAILABLE')
  add('-'.repeat(58))
  if (!report.checks_unavailable.length) add('None')
  report.checks_unavailable.forEach((check) => add(`- ${check}`))
  add('')

  add('RECOMMENDED ACTIONS')
  add('-'.repeat(58))
  report.recommendations.forEach((item, i) => add(`${i + 1}. ${wrap(item, 76).split('\n').join('\n   ')}`))
  add('')
  add(report.disclaimer)
  return lines.join('\n')
}

function wrap(text: string, width = 84): string {
  const words = text.split(/\s+/)
  const lines: string[] = []
  let current = ''
  for (const word of words) {
    if ((current + ' ' + word).trim().length > width) {
      lines.push(current.trim())
      current = word
    } else {
      current = `${current} ${word}`.trim()
    }
  }
  if (current) lines.push(current)
  return lines.join('\n')
}

function truncate(value: string, length: number): string {
  return value.length > length ? `${value.slice(0, length)}…` : value
}

function format(iso: string): string {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? iso : date.toISOString()
}

export function downloadReport(report: Report, formatType: 'json' | 'txt'): void {
  const content = formatType === 'json' ? JSON.stringify(report, null, 2) : reportToText(report)
  const blob = new Blob([content], { type: formatType === 'json' ? 'application/json' : 'text/plain' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `phishguard-report-${report.id.slice(0, 8)}.${formatType}`
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
}

export async function copyReport(report: Report): Promise<void> {
  const text = reportToText(report)
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return
    } catch {
      // Permission denied or unavailable context — fall through to fallback.
    }
  }
  // Fallback for non-secure contexts and denied clipboard permissions.
  const area = document.createElement('textarea')
  area.value = text
  area.style.position = 'fixed'
  area.style.opacity = '0'
  document.body.appendChild(area)
  area.select()
  const copied = document.execCommand('copy')
  area.remove()
  if (!copied) throw new Error('Clipboard access denied')
}

export function defangUrl(raw: string): string {
  return raw
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
}

export async function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return
    } catch {
      // fall through
    }
  }
  const area = document.createElement('textarea')
  area.value = text
  area.style.position = 'fixed'
  area.style.opacity = '0'
  document.body.appendChild(area)
  area.select()
  const copied = document.execCommand('copy')
  area.remove()
  if (!copied) throw new Error('Clipboard access denied')
}

function csvCell(value: unknown): string {
  const s = String(value ?? '').replace(/"/g, '""')
  return `"${s}"`
}

export function exportHistoryCsv(items: HistoryItem[]): void {
  const header = ['ID', 'Type', 'Classification', 'Risk Score', 'Confidence', 'Domain', 'Preview', 'Created At']
  const rows = items.map((item) => [
    item.id,
    item.scan_type,
    item.classification,
    item.risk_score,
    item.confidence,
    item.domain ?? '',
    item.input_preview,
    item.created_at,
  ].map(csvCell).join(','))
  const csv = [header.map(csvCell).join(','), ...rows].join('\r\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `phishguard-history-${new Date().toISOString().slice(0, 10)}.csv`
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
}
