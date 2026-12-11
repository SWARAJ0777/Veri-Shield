import { useEffect, useState } from 'react'
import {
  CircleAlert, CircleHelp, Database, Keyboard, Moon, Server, ShieldCheck, Sun,
} from 'lucide-react'
import { api } from '../lib/api'
import { useTheme } from '../context/ThemeContext'
import type { PlatformStatus } from '../types'
import { TableSkeleton } from '../components/Skeleton'

const SHORTCUTS = [
  { keys: ['Ctrl', 'K'], label: 'Jump to quick scan' },
  { keys: ['/'], label: 'Search scan history' },
  { keys: ['?'], label: 'Open help' },
  { keys: ['Esc'], label: 'Close menu / blur input' },
  { keys: ['Ctrl', 'Enter'], label: 'Run the current scan' },
]

export function HelpSettings() {
  const { theme, setTheme } = useTheme()
  const [status, setStatus] = useState<PlatformStatus | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.status()
      .then(setStatus)
      .catch(() => undefined)
      .finally(() => setLoading(false))
  }, [])

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight sm:text-3xl">Help & settings</h1>
        <p className="mt-1 text-sm muted">Guidance, shortcuts and transparency about what this tool can do</p>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[repeat(2,minmax(0,1fr))]">
        <section className="card p-5 sm:p-6">
          <div className="mb-4 flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-accent-500/10 text-accent-600 dark:text-accent-400"><ShieldCheck size={17} /></span>
            <h2 className="text-sm font-bold">How to read a result</h2>
          </div>
          <ul className="space-y-3 text-xs leading-relaxed muted">
            <li><strong className="text-[color:var(--text)]">Malicious</strong> — strong or independently confirmed evidence of a threat.</li>
            <li><strong className="text-[color:var(--text)]">Suspicious</strong> — multiple warning patterns, but no provider confirmed a known threat.</li>
            <li><strong className="text-[color:var(--text)]">Safe</strong> — no significant indicators in the checks that ran. This is not proof of safety.</li>
            <li><strong className="text-[color:var(--text)]">Unknown</strong> — too little usable evidence to judge.</li>
          </ul>
          <p className="mt-4 rounded-xl bg-slate-500/8 p-3 text-xs muted">
            Heuristic warnings and confirmed provider matches are labelled with different sources in every report.
            Unavailable checks are listed explicitly and are never treated as clean results.
          </p>
        </section>

        <section className="card p-5 sm:p-6">
          <div className="mb-4 flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-accent-500/10 text-accent-600 dark:text-accent-400"><Keyboard size={17} /></span>
            <h2 className="text-sm font-bold">Keyboard shortcuts</h2>
          </div>
          <ul className="space-y-2.5">
            {SHORTCUTS.map((shortcut) => (
              <li key={shortcut.label} className="flex items-center justify-between gap-3 text-xs">
                <span className="muted">{shortcut.label}</span>
                <span className="flex gap-1">{shortcut.keys.map((key) => <span key={key} className="kbd">{key}</span>)}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="card p-5 sm:p-6">
          <div className="mb-4 flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-accent-500/10 text-accent-600 dark:text-accent-400"><CircleHelp size={17} /></span>
            <h2 className="text-sm font-bold">Appearance & data</h2>
          </div>
          <p className="text-xs muted">Theme preference is saved in this browser.</p>
          <div className="mt-3 inline-flex rounded-xl border p-1" style={{ borderColor: 'var(--card-border)' }} role="group" aria-label="Theme">
            {([
              { value: 'light' as const, label: 'Light', icon: Sun },
              { value: 'dark' as const, label: 'Dark', icon: Moon },
            ]).map(({ value, label, icon: Icon }) => (
              <button
                key={value}
                onClick={() => setTheme(value)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  theme === value ? 'bg-accent-500/15 text-accent-700 dark:text-accent-300' : 'muted'
                }`}
              >
                <Icon size={14} /> {label}
              </button>
            ))}
          </div>
          <div className="mt-5 flex items-start gap-2 rounded-xl bg-slate-500/8 p-3 text-xs muted">
            <Database size={15} className="mt-0.5 shrink-0" />
            <span>
              History lives in the local SQLite database. {status?.features.store_raw_content
                ? 'Raw content retention is enabled so records can be rescanned.'
                : 'Raw content retention is disabled; only redacted previews are stored.'}
              Delete individual records or clear everything from Scan History.
            </span>
          </div>
        </section>

        <section className="card p-5 sm:p-6">
          <div className="mb-4 flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-accent-500/10 text-accent-600 dark:text-accent-400"><Server size={17} /></span>
            <h2 className="text-sm font-bold">Provider status</h2>
          </div>
          {loading ? <TableSkeleton rows={3} /> : status ? (
            <ul className="space-y-3">
              {status.providers.map((provider) => (
                <li key={provider.id} className="flex items-center justify-between gap-3 text-xs">
                  <span>
                    <span className="font-semibold">{provider.name}</span>
                    <span className="block muted">{provider.note}</span>
                  </span>
                  <span className={`chip text-[11px] ring-1 ring-inset ${provider.configured
                    ? 'bg-emerald-500/10 text-emerald-700 ring-emerald-500/25 dark:text-emerald-300'
                    : 'bg-slate-500/10 text-slate-600 ring-slate-400/25 dark:text-slate-300'}`}>
                    {provider.configured ? 'Active' : 'Not configured'}
                  </span>
                </li>
              ))}
            </ul>
          ) : <p className="text-xs muted">Could not load provider status.</p>}
          <p className="mt-4 text-[11px] muted">
            Network checks: {status?.features.network_checks ? 'enabled' : 'disabled'} ·
            API v{status?.version ?? '—'} · {status?.environment ?? '—'}
          </p>
        </section>
      </div>

      <section className="card border-amber-500/25 p-5 sm:p-6">
        <div className="flex items-start gap-3">
          <CircleAlert size={18} className="mt-0.5 shrink-0 text-amber-500" />
          <div>
            <h2 className="text-sm font-bold">Limitations</h2>
            <ul className="mt-3 space-y-2 text-xs leading-relaxed muted">
              <li>Heuristics can produce false positives and false negatives. A clean scan is not a guarantee.</li>
              <li>Brand, TLD and phrase lists are indicative, not exhaustive, and may flag legitimate content.</li>
              <li>Unconfigured or unreachable providers are reported as such; no reputation data is invented.</li>
              <li>Redirect inspection validates DNS answers at each hop but cannot fully prevent DNS rebinding. Enforce egress allow-listing in production.</li>
              <li>Message analysis does not parse email authentication headers (SPF/DKIM/DMARC) and cannot verify sender identity.</li>
            </ul>
          </div>
        </div>
      </section>
    </div>
  )
}
