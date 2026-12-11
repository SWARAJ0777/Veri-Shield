import { useMemo, useState, type ReactNode } from 'react'
import {
  AlertTriangle, Check, CheckCircle2, ChevronRight, Clipboard, Download, FileText,
  Globe2, Link2, Loader2, Lock, MailCheck, MessageSquareText, RefreshCw, Search, ShieldAlert, Sparkles,
} from 'lucide-react'
import type { Indicator, IntelResult, MessageHighlight, Report, Severity } from '../types'
import { confidenceLabel, formatDate, severityStyles } from '../lib/format'
import { copyReport, copyText, defangUrl, downloadReport } from '../lib/report'
import { useToast } from '../context/ToastContext'
import { RiskBadge } from './RiskBadge'
import { ScoreGauge } from './ScoreGauge'

function Panel({ title, icon: Icon, children, subtitle, right }: {
  title: string
  icon: typeof Globe2
  children: ReactNode
  subtitle?: string
  right?: ReactNode
}) {
  return (
    <section className="card p-5 sm:p-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-accent-500/10 text-accent-600 dark:text-accent-400">
            <Icon size={17} />
          </span>
          <div>
            <h2 className="text-sm font-bold">{title}</h2>
            {subtitle && <p className="text-xs muted">{subtitle}</p>}
          </div>
        </div>
        {right}
      </div>
      {children}
    </section>
  )
}

function Field({ label, value, mono = false }: { label: string; value: string | number | null | undefined; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-semibold uppercase tracking-wider muted">{label}</dt>
      <dd className={`mt-1 break-words text-sm ${mono ? 'font-mono text-xs' : ''}`}>
        {value === null || value === undefined || value === '' ? '—' : value}
      </dd>
    </div>
  )
}

const intelStyles: Record<IntelResult['status'], string> = {
  match: 'bg-red-500/12 text-red-700 ring-red-500/30 dark:text-red-300',
  no_match: 'bg-emerald-500/12 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300',
  not_configured: 'bg-slate-500/10 text-slate-600 ring-slate-400/25 dark:text-slate-300',
  unavailable: 'bg-amber-500/12 text-amber-700 ring-amber-500/30 dark:text-amber-300',
  error: 'bg-amber-500/12 text-amber-700 ring-amber-500/30 dark:text-amber-300',
  rate_limited: 'bg-amber-500/12 text-amber-700 ring-amber-500/30 dark:text-amber-300',
}

const authBadgeStyles: Record<'pass' | 'fail' | 'unknown', string> = {
  pass: 'bg-emerald-500/12 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300',
  fail: 'bg-red-500/12 text-red-700 ring-red-500/30 dark:text-red-300',
  unknown: 'bg-slate-500/10 text-slate-600 ring-slate-400/25 dark:text-slate-300',
}

export function ReportView({ report, onRescan, rescanning = false }: {
  report: Report
  onRescan?: () => void
  rescanning?: boolean
}) {
  const { notify } = useToast()
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState('')
  const [sevFilter, setSevFilter] = useState<Severity | 'all'>('all')
  const [indSearch, setIndSearch] = useState('')

  async function handleCopy() {
    try {
      await copyReport(report)
      setCopied(true)
      setCopyError('')
      notify('Report copied to clipboard', 'success')
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopyError('Clipboard unavailable — use Download instead.')
      notify('Clipboard unavailable — use Download instead', 'error')
    }
  }

  const meaningful = report.indicators.filter((i) => i.severity !== 'info')

  const sourceBreakdown = useMemo(() => {
    const totals = { heuristic: 0, network: 0, intel: 0 }
    for (const ind of report.indicators) {
      totals[ind.source] += Number(ind.weight || 0)
    }
    const sum = totals.heuristic + totals.network + totals.intel
    return { ...totals, sum }
  }, [report.indicators])

  const filteredIndicators = useMemo(() => {
    const q = indSearch.trim().toLowerCase()
    return report.indicators.filter((ind) => {
      if (sevFilter !== 'all' && ind.severity !== sevFilter) return false
      if (q) {
        const hay = `${ind.title} ${ind.description} ${ind.evidence}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [report.indicators, sevFilter, indSearch])

  const emailHeaders = report.message?.email_headers
  const defangTarget = report.target?.url || report.target?.raw || ''

  async function handleCopyDefanged() {
    if (!defangTarget) return
    try {
      await copyText(defangUrl(defangTarget))
      notify('Defanged URL copied safely', 'success')
    } catch {
      notify('Clipboard unavailable', 'error')
    }
  }

  return (
    <div className="space-y-5">
      {/* Verdict hero */}
      <section className="card relative overflow-hidden p-5 sm:p-7">
        <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent-400/60 to-transparent" />
        <div className="flex flex-col gap-6 sm:flex-row sm:items-center">
          <ScoreGauge score={report.risk_score} size={140} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <RiskBadge classification={report.classification} size="lg" />
              <span className="chip bg-slate-500/10 text-xs muted ring-1 ring-inset" style={{ borderColor: 'var(--card-border)' }}>
                {confidenceLabel[report.confidence]}
              </span>
              <span className="chip bg-sky-500/10 text-xs text-sky-700 ring-1 ring-inset ring-sky-500/25 dark:text-sky-300">
                {report.scan_type === 'url' ? 'URL scan' : 'Message scan'}
              </span>
            </div>
            <p className="mt-4 text-sm leading-relaxed">{report.explanation}</p>

            {/* Source contribution bar */}
            {sourceBreakdown.sum > 0 && (
              <div className="mt-4">
                <div className="mb-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] muted">
                  <span className="font-semibold text-[color:var(--text)]">Weight breakdown:</span>
                  <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-amber-500" /> Heuristic +{Math.round(sourceBreakdown.heuristic)}</span>
                  <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-sky-500" /> Network +{Math.round(sourceBreakdown.network)}</span>
                  <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-red-500" /> Threat Intel +{Math.round(sourceBreakdown.intel)}</span>
                </div>
                <div className="flex h-2 w-full overflow-hidden rounded-full bg-slate-500/15">
                  <div className="bg-amber-500 transition-all" style={{ width: `${(sourceBreakdown.heuristic / sourceBreakdown.sum) * 100}%` }} />
                  <div className="bg-sky-500 transition-all" style={{ width: `${(sourceBreakdown.network / sourceBreakdown.sum) * 100}%` }} />
                  <div className="bg-red-500 transition-all" style={{ width: `${(sourceBreakdown.intel / sourceBreakdown.sum) * 100}%` }} />
                </div>
              </div>
            )}

            <p className="mt-3 text-xs muted">Scanned {formatDate(report.created_at)} · Report {report.id.slice(0, 12)}…</p>
          </div>
        </div>

        <div className="mt-6 flex flex-wrap gap-2 border-t pt-5" style={{ borderColor: 'var(--card-border)' }}>
          <button className="btn-ghost" onClick={handleCopy}>
            {copied ? <Check size={16} /> : <Clipboard size={16} />} {copied ? 'Copied' : 'Copy report'}
          </button>
          <button className="btn-ghost" onClick={() => { downloadReport(report, 'json'); notify('Downloaded JSON report', 'success') }}>
            <Download size={16} /> Download JSON
          </button>
          <button className="btn-ghost" onClick={() => { downloadReport(report, 'txt'); notify('Downloaded TXT report', 'success') }}>
            <FileText size={16} /> Download TXT
          </button>
          {defangTarget && (
            <button className="btn-ghost" onClick={() => void handleCopyDefanged()} title={`Copy as ${defangUrl(defangTarget)}`}>
              <Link2 size={16} /> Copy defanged URL
            </button>
          )}
          {onRescan && (
            <button className="btn-primary ml-auto" onClick={onRescan} disabled={rescanning}>
              {rescanning ? <Loader2 size={16} className="animate-spin" /> : <RefreshCw size={16} />} Rescan
            </button>
          )}
        </div>
        {copyError && <p className="mt-2 text-xs text-amber-600 dark:text-amber-400">{copyError}</p>}
      </section>

      <div className="flex items-start gap-2 rounded-xl border border-amber-500/25 bg-amber-500/8 px-4 py-3 text-xs leading-relaxed text-amber-800 dark:text-amber-300">
        <AlertTriangle size={16} className="mt-0.5 shrink-0" />
        <span>{report.disclaimer}</span>
      </div>

      {/* Target / message details */}
      {report.target && (
        <Panel title="URL & domain details" icon={Globe2} subtitle="Parsed destination and structural facts">
          <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <Field label="Submitted URL" value={report.target.raw} mono />
            <Field label="Normalised URL" value={report.target.url} mono />
            <Field label="Host" value={report.target.host_ascii} mono />
            <Field label="Registrable domain" value={report.target.registrable_domain} mono />
            <Field label="Subdomain" value={report.target.subdomain} mono />
            <Field label="TLD" value={report.target.suffix} mono />
            <Field label="Scheme" value={report.target.scheme} />
            <Field label="Port" value={report.target.port ?? 'default'} />
            <Field label="IP literal" value={report.target.is_ip ? report.target.ip_address : 'No'} />
            <Field label="Shortener" value={report.target.is_shortener ? 'Yes' : 'No'} />
            {!report.target.valid && <Field label="Parse error" value={report.target.error} />}
          </dl>
        </Panel>
      )}

      {emailHeaders?.detected && (
        <Panel title="Email header forensics" icon={MailCheck} subtitle="Parsed authentication and sender alignment">
          <div className="mb-4 flex flex-wrap gap-2">
            {(['spf', 'dkim', 'dmarc'] as const).map((proto) => (
              <span key={proto} className={`chip text-xs uppercase ring-1 ring-inset ${authBadgeStyles[emailHeaders[proto]]}`}>
                {proto}: {emailHeaders[proto]}
              </span>
            ))}
          </div>
          <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <Field label="From domain" value={emailHeaders.from_domain} mono />
            <Field label="Reply-To domain" value={emailHeaders.reply_to_domain} mono />
            <Field label="Return-Path domain" value={emailHeaders.return_path_domain} mono />
            {emailHeaders.subject && <Field label="Subject" value={emailHeaders.subject} />}
          </dl>
        </Panel>
      )}

      {report.message && (
        <Panel title="Message analysis" icon={MessageSquareText} subtitle="Links are never opened automatically">
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3">
            <Field label="Length" value={`${report.message.length} characters`} />
            <Field label="Links found" value={report.message.extracted_urls.length} />
            <Field label="Links analysed" value={report.link_findings.length} />
          </dl>
          {report.message.extracted_urls.length > 0 && (
            <div className="mt-4 space-y-2">
              <p className="section-title">Extracted links</p>
              {report.message.extracted_urls.map((url, idx) => (
                <div key={`${url}-${idx}`} className="break-all rounded-lg border px-3 py-2 font-mono text-xs" style={{ borderColor: 'var(--card-border)' }}>
                  {url}
                </div>
              ))}
            </div>
          )}
          {report.input_value && report.message.highlights && report.message.highlights.length > 0 && (
            <HighlightedMessage text={report.input_value} highlights={report.message.highlights} />
          )}
        </Panel>
      )}

      {/* Indicators with interactive filter */}
      <Panel
        title="Detected indicators"
        icon={ShieldAlert}
        subtitle={`${report.indicators.length} total · ${meaningful.length} with risk weight`}
        right={report.indicators.length > 0 ? (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 muted" />
              <input
                type="text"
                value={indSearch}
                onChange={(e) => setIndSearch(e.target.value)}
                placeholder="Filter signals…"
                className="rounded-lg border bg-transparent py-1 pl-7 pr-2.5 text-xs outline-none focus:border-accent-500"
                style={{ borderColor: 'var(--card-border)' }}
                aria-label="Filter indicators"
              />
            </div>
            <div className="inline-flex flex-wrap gap-1">
              {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSevFilter(sev)}
                  className={`rounded-md px-2 py-1 text-[11px] font-semibold capitalize transition ${
                    sevFilter === sev
                      ? 'bg-accent-500/15 text-accent-700 dark:text-accent-300'
                      : 'muted hover:bg-slate-500/10'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>
        ) : undefined}
      >
        {!report.indicators.length ? (
          <p className="text-sm muted">No indicators were recorded by the checks that ran.</p>
        ) : !filteredIndicators.length ? (
          <p className="text-sm muted">No indicators match your current filter.</p>
        ) : (
          <ul className="space-y-3">
            {filteredIndicators.map((indicator, idx) => (
              <IndicatorRow key={`${indicator.id}-${idx}`} indicator={indicator} />
            ))}
          </ul>
        )}
      </Panel>

      {/* Link findings */}
      {report.link_findings.length > 0 && (
        <Panel title="Embedded link findings" icon={Link2} subtitle="Each extracted link analysed with reduced weight">
          <div className="space-y-3">
            {report.link_findings.map((link, idx) => (
              <div key={`${link.url}-${idx}`} className="rounded-xl border p-3" style={{ borderColor: 'var(--card-border)' }}>
                <p className="break-all font-mono text-xs">{link.url}</p>
                <p className="mt-1 text-xs muted">Domain: {link.domain || '—'} · {link.indicators.length} indicator(s)</p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {link.indicators.slice(0, 5).map((indicator, iIdx) => (
                    <span key={`${indicator.id}-${iIdx}`} className={`chip text-[11px] ring-1 ring-inset ${severityStyles[indicator.severity]}`}>
                      {indicator.title}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {/* Threat intelligence */}
      <Panel title="Threat intelligence" icon={Sparkles} subtitle="Confirmed matches are labelled separately from heuristics">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[520px] text-left text-sm">
            <thead>
              <tr className="border-b text-[11px] uppercase tracking-wider muted" style={{ borderColor: 'var(--card-border)' }}>
                <th className="pb-2 pr-3 font-semibold">Provider</th>
                <th className="pb-2 pr-3 font-semibold">Status</th>
                <th className="pb-2 font-semibold">Detail</th>
              </tr>
            </thead>
            <tbody>
              {report.threat_intel.map((item, idx) => (
                <tr key={`${item.provider}-${item.target}-${idx}`} className="border-b last:border-0" style={{ borderColor: 'var(--card-border)' }}>
                  <td className="py-3 pr-3 font-semibold">
                    {item.provider}
                    {item.target && <span className="mt-0.5 block max-w-[220px] truncate font-mono text-[10px] muted">{item.target}</span>}
                  </td>
                  <td className="py-3 pr-3">
                    <span className={`chip text-[11px] ring-1 ring-inset ${intelStyles[item.status]}`}>
                      {item.status.replace('_', ' ')}{item.cached ? ' · cached' : ''}
                    </span>
                  </td>
                  <td className="py-3 text-xs muted">{item.detail}</td>
                </tr>
              ))}
              {!report.threat_intel.length && <tr><td colSpan={3} className="py-3 text-sm muted">No provider checks were applicable to this input.</td></tr>}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Network */}
      {report.network && (
        <Panel title="Redirect & transport inspection" icon={ChevronRight} subtitle="SSRF-protected, headers only, no page execution">
          <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <Field label="Status" value={report.network.status} />
            <Field label="Redirects" value={report.network.redirect_count} />
            <Field label="Final scheme" value={report.network.final_scheme || '—'} />
            <Field label="Final URL" value={report.network.final_url} mono />
            <Field label="Resolved IPs" value={report.network.resolved_ips.join(', ')} mono />
            <Field label="HSTS" value={report.network.hsts ? 'Present' : 'Not observed'} />
            {report.network.tls_info && (
              <Field
                label="TLS certificate"
                value={report.network.tls_info.valid
                  ? `${report.network.tls_info.issuer ?? 'Valid'}${typeof report.network.tls_info.days_remaining === 'number' ? ` (${report.network.tls_info.days_remaining}d left)` : ''}`
                  : `Invalid: ${report.network.tls_info.error ?? 'error'}`}
              />
            )}
            {report.network.rdap_info && (
              <Field
                label="Domain age (RDAP)"
                value={typeof report.network.rdap_info.age_days === 'number'
                  ? `${report.network.rdap_info.age_days} day(s)${report.network.rdap_info.registrar ? ` · ${report.network.rdap_info.registrar}` : ''}`
                  : report.network.rdap_info.registrar ?? '—'}
              />
            )}
          </dl>
          <p className="mt-3 text-xs muted">{report.network.detail}</p>
          {report.network.hops.length > 0 && (
            <div className="mt-4 space-y-2">
              <p className="section-title">Redirect chain</p>
              <div className="space-y-2 border-l-2 pl-3.5" style={{ borderColor: 'var(--card-border)' }}>
                {report.network.hops.map((hop, index) => {
                  const isRedirect = hop.status !== null && hop.status >= 300 && hop.status < 400
                  return (
                    <div key={`${hop.url}-${index}`} className="flex flex-col gap-1.5 rounded-xl border px-3 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between" style={{ borderColor: 'var(--card-border)' }}>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-slate-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold">Hop {index + 1}</span>
                          {hop.hsts && <span className="inline-flex items-center gap-0.5 text-[10px] text-emerald-600 dark:text-emerald-400"><Lock size={10} /> HSTS</span>}
                          {hop.server && <span className="truncate font-mono text-[10px] muted">{hop.server}</span>}
                        </div>
                        <p className="mt-1 break-all font-mono">{hop.url}</p>
                      </div>
                      <span className={`chip shrink-0 text-[11px] ring-1 ring-inset ${
                        isRedirect
                          ? 'bg-amber-500/12 text-amber-700 ring-amber-500/30 dark:text-amber-300'
                          : 'bg-emerald-500/12 text-emerald-700 ring-emerald-500/30 dark:text-emerald-300'
                      }`}>
                        HTTP {hop.status ?? '—'}{hop.location ? ` → ${hop.location.slice(0, 48)}` : ''}
                      </span>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* Checks coverage */}
      <div className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[repeat(2,minmax(0,1fr))]">
        <Panel title="Checks performed" icon={CheckCircle2}>
          <ul className="space-y-2 text-sm">
            {report.checks_performed.map((check, idx) => (
              <li key={`${check}-${idx}`} className="flex items-start gap-2"><Check size={15} className="mt-0.5 shrink-0 text-emerald-500" />{check}</li>
            ))}
          </ul>
        </Panel>
        <Panel title="Unavailable checks" icon={AlertTriangle} subtitle="Never treated as clean results">
          {!report.checks_unavailable.length ? (
            <p className="text-sm muted">All applicable checks produced a result.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {report.checks_unavailable.map((check, idx) => (
                <li key={`${check}-${idx}`} className="flex items-start gap-2"><AlertTriangle size={15} className="mt-0.5 shrink-0 text-amber-500" />{check}</li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {/* Recommendations */}
      <Panel title="Recommended actions" icon={ShieldAlert}>
        <ol className="space-y-3">
          {report.recommendations.map((item, index) => (
            <li key={`${item}-${index}`} className="flex gap-3 text-sm">
              <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-accent-500/12 text-xs font-bold text-accent-600 dark:text-accent-400">{index + 1}</span>
              <span>{item}</span>
            </li>
          ))}
        </ol>
      </Panel>
    </div>
  )
}

function IndicatorRow({ indicator }: { indicator: Indicator }) {
  return (
    <li className="rounded-xl border p-3.5 transition hover:border-accent-500/30" style={{ borderColor: 'var(--card-border)' }}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={`chip text-[11px] ring-1 ring-inset ${severityStyles[indicator.severity]}`}>{indicator.severity}</span>
        <span className="chip bg-slate-500/10 text-[11px] muted ring-1 ring-inset" style={{ borderColor: 'var(--card-border)' }}>{indicator.source}</span>
        <span className="text-sm font-semibold">{indicator.title}</span>
        <span className="ml-auto font-mono text-[11px] muted">+{indicator.weight}</span>
      </div>
      <p className="mt-2 text-xs leading-relaxed muted">{indicator.description}</p>
      {indicator.evidence && (
        <p className="mt-2 break-all rounded-lg bg-slate-500/8 px-2.5 py-1.5 font-mono text-[11px] muted">{indicator.evidence}</p>
      )}
    </li>
  )
}

function HighlightedMessage({ text, highlights }: { text: string; highlights: MessageHighlight[] }) {
  const sample = text.slice(0, 8000)
  const nodes: ReactNode[] = []
  let cursor = 0

  highlights.forEach((h, idx) => {
    if (h.start > cursor) {
      nodes.push(<span key={`t-${idx}`}>{sample.slice(cursor, h.start)}</span>)
    }
    const tone = h.severity === 'high'
      ? 'bg-red-500/18 text-red-800 ring-red-500/35 dark:text-red-200'
      : h.severity === 'medium'
        ? 'bg-amber-500/18 text-amber-900 ring-amber-500/35 dark:text-amber-200'
        : 'bg-emerald-500/15 text-emerald-900 ring-emerald-500/30 dark:text-emerald-200'
    nodes.push(
      <mark
        key={`h-${idx}`}
        title={h.label}
        className={`rounded px-1 py-0.5 font-semibold ring-1 ring-inset ${tone}`}
      >
        {sample.slice(h.start, h.end)}
      </mark>,
    )
    cursor = h.end
  })
  if (cursor < sample.length) {
    nodes.push(<span key="tail">{sample.slice(cursor)}</span>)
  }

  return (
    <div className="mt-5 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="section-title">Annotated message highlights</p>
        <span className="text-[11px] muted">{highlights.length} flagged span(s) — hover for reason</span>
      </div>
      <div
        className="max-h-72 overflow-y-auto whitespace-pre-wrap break-words rounded-xl border p-3.5 font-mono text-xs leading-relaxed"
        style={{ borderColor: 'var(--card-border)' }}
      >
        {nodes}
      </div>
    </div>
  )
}
