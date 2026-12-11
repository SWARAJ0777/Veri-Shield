import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowRight, Clock3, Link2, MessageSquareText, Radar, ShieldCheck, Sparkles } from 'lucide-react'
import { api } from '../lib/api'
import { formatDate } from '../lib/format'
import type { HistoryItem, ScanType, Stats } from '../types'
import { RiskBadge } from '../components/RiskBadge'
import { ScanForm } from '../components/ScanForm'
import { TableSkeleton } from '../components/Skeleton'

export function Dashboard() {
  const [mode, setMode] = useState<ScanType>('url')
  const [stats, setStats] = useState<Stats | null>(null)
  const [recent, setRecent] = useState<HistoryItem[]>([])
  const [loading, setLoading] = useState(true)
  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    let active = true
    Promise.all([api.stats(), api.listHistory({ limit: 5 })])
      .then(([s, h]) => {
        if (!active) return
        setStats(s)
        setRecent(h.items)
      })
      .catch(() => { /* overview is optional; scanning still works */ })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [refreshKey])

  return (
    <div className="space-y-8">
      <section className="relative overflow-hidden rounded-3xl border p-6 sm:p-10" style={{ borderColor: 'var(--card-border)' }}>
        <div className="absolute -right-20 -top-28 h-72 w-72 rounded-full bg-accent-500/10 blur-3xl" aria-hidden="true" />
        <div className="relative">
          <span className="chip bg-accent-500/12 text-xs font-semibold text-accent-700 ring-1 ring-inset ring-accent-500/25 dark:text-accent-300">
            <Radar size={13} /> Evidence-based threat analysis
          </span>
          <h1 className="mt-5 max-w-2xl text-3xl font-extrabold leading-tight tracking-tight sm:text-5xl">
            Spot the scam <span className="text-accent-500">before</span> it spots you.
          </h1>
          <p className="mt-4 max-w-2xl text-sm leading-relaxed muted sm:text-base">
            Paste a link, message or email. PhishGuard combines domain analysis, language patterns,
            redirect inspection and threat-intelligence lookups into one clear, explainable report.
          </p>
        </div>
      </section>

      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
        <section>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-bold">Quick scan</h2>
              <p className="text-xs muted">Choose what you want to analyse</p>
            </div>
            <div className="inline-flex rounded-xl border p-1" style={{ borderColor: 'var(--card-border)' }} role="tablist">
              {([
                { id: 'url' as const, label: 'URL', icon: Link2 },
                { id: 'message' as const, label: 'Message', icon: MessageSquareText },
              ]).map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  role="tab"
                  aria-selected={mode === id}
                  onClick={() => setMode(id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    mode === id ? 'bg-accent-500/15 text-accent-700 dark:text-accent-300' : 'muted'
                  }`}
                >
                  <Icon size={14} /> {label}
                </button>
              ))}
            </div>
          </div>
          <ScanForm mode={mode} compact onScanned={() => setRefreshKey((k) => k + 1)} />
        </section>

        <section className="space-y-5">
          <div>
            <h2 className="text-lg font-bold">Security overview</h2>
            <p className="text-xs muted">From your locally stored scan history</p>
          </div>
          <div className="grid grid-cols-[repeat(2,minmax(0,1fr))] gap-3">
            <StatCard label="Total scans" value={stats?.total ?? 0} icon={ShieldCheck} tone="accent" />
            <StatCard label="Malicious" value={stats?.by_classification.Malicious ?? 0} icon={Radar} tone="red" />
            <StatCard label="Suspicious" value={stats?.by_classification.Suspicious ?? 0} icon={Sparkles} tone="amber" />
            <StatCard label="Safe" value={stats?.by_classification.Safe ?? 0} icon={ShieldCheck} tone="green" />
          </div>

          {stats && stats.total > 0 && (
            <div className="card p-4">
              <div className="mb-2 flex items-center justify-between text-xs">
                <span className="font-semibold">Threat distribution</span>
                <span className="muted">{stats.total} total</span>
              </div>
              <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-500/15">
                {([
                  { key: 'Malicious', color: 'bg-red-500' },
                  { key: 'Suspicious', color: 'bg-amber-500' },
                  { key: 'Safe', color: 'bg-emerald-500' },
                  { key: 'Unknown', color: 'bg-slate-400' },
                ] as const).map(({ key, color }) => {
                  const pct = (stats.by_classification[key] / stats.total) * 100
                  return pct > 0 ? (
                    <div
                      key={key}
                      className={`${color} transition-all duration-500`}
                      style={{ width: `${pct}%` }}
                      title={`${key}: ${stats.by_classification[key]} (${Math.round(pct)}%)`}
                    />
                  ) : null
                })}
              </div>
              <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[10px] muted">
                <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-red-500" /> Malicious</span>
                <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-amber-500" /> Suspicious</span>
                <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-emerald-500" /> Safe</span>
                <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-slate-400" /> Unknown</span>
              </div>
            </div>
          )}

          <div className="card p-5">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-bold">Recent scans</h3>
              <Link to="/history" className="inline-flex items-center gap-1 text-xs font-semibold text-accent-600 dark:text-accent-400">
                View all <ArrowRight size={13} />
              </Link>
            </div>
            {loading ? (
              <TableSkeleton rows={3} />
            ) : recent.length ? (
              <ul className="space-y-2.5">
                {recent.map((item) => (
                  <li key={item.id}>
                    <Link to={`/results/${item.id}`} className="flex items-center gap-3 rounded-xl border p-2.5 transition hover:bg-slate-500/8" style={{ borderColor: 'var(--card-border)' }}>
                      <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-slate-500/10">
                        {item.scan_type === 'url' ? <Link2 size={15} /> : <MessageSquareText size={15} />}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-[11px]">{item.input_preview}</span>
                        <span className="flex items-center gap-1 text-[10px] muted"><Clock3 size={10} /> {formatDate(item.created_at)}</span>
                      </span>
                      <RiskBadge classification={item.classification} size="sm" />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="py-6 text-center text-xs muted">No scans yet. Your results will appear here.</p>
            )}
          </div>
        </section>
      </div>

      <section className="grid grid-cols-[minmax(0,1fr)] gap-4 sm:grid-cols-[repeat(3,minmax(0,1fr))]">
        {[
          { n: '01', title: 'Parse & inspect', text: 'URLs are parsed, domains decomposed and redirects followed with internal-address blocking.' },
          { n: '02', title: 'Score evidence', text: 'Each signal carries an explicit weight. Confirmed provider matches are shown separately from heuristics.' },
          { n: '03', title: 'Explain & act', text: 'Get a readable report with warnings, unavailable checks and concrete safety actions.' },
        ].map((step) => (
          <div key={step.n} className="card p-5">
            <span className="font-mono text-xs font-bold text-accent-500">{step.n}</span>
            <h3 className="mt-2 text-sm font-bold">{step.title}</h3>
            <p className="mt-1.5 text-xs leading-relaxed muted">{step.text}</p>
          </div>
        ))}
      </section>
    </div>
  )
}

function StatCard({ label, value, icon: Icon, tone }: {
  label: string
  value: number
  icon: typeof ShieldCheck
  tone: 'accent' | 'red' | 'amber' | 'green'
}) {
  const tones = {
    accent: 'text-accent-600 dark:text-accent-400 bg-accent-500/10',
    red: 'text-red-600 dark:text-red-400 bg-red-500/10',
    amber: 'text-amber-600 dark:text-amber-400 bg-amber-500/10',
    green: 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10',
  }
  return (
    <div className="card p-4">
      <div className={`grid h-8 w-8 place-items-center rounded-lg ${tones[tone]}`}><Icon size={16} /></div>
      <p className="mt-3 text-2xl font-extrabold">{value}</p>
      <p className="text-[11px] muted">{label}</p>
    </div>
  )
}
