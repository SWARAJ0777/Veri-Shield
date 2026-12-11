import { Link } from 'react-router-dom'
import { ArrowRight, CheckCircle2 } from 'lucide-react'
import type { Report } from '../types'
import { confidenceLabel, severityStyles } from '../lib/format'
import { RiskBadge } from './RiskBadge'
import { ScoreGauge } from './ScoreGauge'

export function ResultSummary({ report }: { report: Report }) {
  return (
    <div className="card animate-fade-up mt-5 overflow-hidden">
      <div className="flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:p-6">
        <div className="shrink-0">
          <ScoreGauge score={report.risk_score} size={112} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <RiskBadge classification={report.classification} size="lg" />
            <span className="chip bg-slate-500/10 text-xs muted ring-1 ring-inset" style={{ borderColor: 'var(--card-border)' }}>
              {confidenceLabel[report.confidence]}
            </span>
            {report.threat_intel_confirmed && (
              <span className="chip bg-red-500/10 text-xs text-red-600 ring-1 ring-inset ring-red-500/25 dark:text-red-300">
                Confirmed by provider
              </span>
            )}
          </div>
          <p className="mt-3 text-sm leading-relaxed muted">{report.explanation}</p>
          <div className="mt-3 flex flex-wrap gap-2">
            {report.indicators.slice(0, 3).map((indicator) => (
              <span key={indicator.id} className={`chip ring-1 ring-inset ${severityStyles[indicator.severity]}`}>
                <CheckCircle2 size={12} /> {indicator.title}
              </span>
            ))}
            {!report.indicators.length && <span className="text-xs muted">No heuristic indicators recorded.</span>}
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-t px-5 py-3 sm:px-6"
        style={{ borderColor: 'var(--card-border)' }}>
        <span className="font-mono text-[11px] muted">Scan ID {report.id.slice(0, 12)}…</span>
        <Link to={`/results/${report.id}`} className="btn-primary">
          Open full report <ArrowRight size={15} />
        </Link>
      </div>
    </div>
  )
}
