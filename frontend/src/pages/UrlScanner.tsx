import { useState } from 'react'
import { Link } from 'react-router-dom'
import {
  AlertOctagon, ArrowRight, Ban, CircleAlert, Layers, Link2, Loader2, LockKeyhole, Sparkles,
} from 'lucide-react'
import { api, ApiError } from '../lib/api'
import { useToast } from '../context/ToastContext'
import type { Report } from '../types'
import { RiskBadge } from '../components/RiskBadge'
import { ScanForm } from '../components/ScanForm'

export function UrlScanner() {
  const { notify } = useToast()
  const [tab, setTab] = useState<'single' | 'batch'>('single')
  const [batchText, setBatchText] = useState('')
  const [batchLoading, setBatchLoading] = useState(false)
  const [batchError, setBatchError] = useState('')
  const [batchReports, setBatchReports] = useState<Report[]>([])

  async function runBatch() {
    const urls = batchText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
    if (!urls.length) {
      setBatchError('Paste at least one URL (one per line).')
      return
    }
    if (urls.length > 10) {
      setBatchError('You can scan up to 10 URLs at a time.')
      return
    }
    setBatchLoading(true)
    setBatchError('')
    setBatchReports([])
    try {
      const res = await api.scanBatch(urls, true)
      setBatchReports(res.results.map((r) => r.report))
      notify(`Scanned ${res.total} URL(s) successfully`, 'success')
    } catch (err) {
      setBatchError(err instanceof ApiError ? err.message : 'Batch scan failed.')
    } finally {
      setBatchLoading(false)
    }
  }

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
      <div>
        <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-2xl font-extrabold tracking-tight sm:text-3xl">URL scanner</h1>
            <p className="mt-2 text-sm muted">
              Analyse domains, typosquatting, IP addresses and shortened links for phishing patterns.
            </p>
          </div>
          <div className="inline-flex rounded-xl border p-1" style={{ borderColor: 'var(--card-border)' }} role="tablist">
            <button
              role="tab"
              aria-selected={tab === 'single'}
              onClick={() => setTab('single')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                tab === 'single' ? 'bg-accent-500/15 text-accent-700 dark:text-accent-300' : 'muted'
              }`}
            >
              <Link2 size={14} /> Single URL
            </button>
            <button
              role="tab"
              aria-selected={tab === 'batch'}
              onClick={() => setTab('batch')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                tab === 'batch' ? 'bg-accent-500/15 text-accent-700 dark:text-accent-300' : 'muted'
              }`}
            >
              <Layers size={14} /> Bulk (up to 10)
            </button>
          </div>
        </div>

        {tab === 'single' ? (
          <ScanForm mode="url" />
        ) : (
          <div className="space-y-5">
            <div className="card relative overflow-hidden p-5 sm:p-6">
              {batchLoading && <div className="scan-beam" aria-hidden="true" />}
              <div className="mb-3 flex items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold">Bulk URL analysis</h2>
                  <p className="text-xs muted">Paste up to 10 URLs, one per line — scanned concurrently</p>
                </div>
                <button
                  type="button"
                  className="rounded-lg border px-2.5 py-1 text-[11px] font-medium muted transition hover:bg-slate-500/10"
                  style={{ borderColor: 'var(--card-border)' }}
                  onClick={() => {
                    setBatchText([
                      'https://paypal-secure.login-verification.top/verify',
                      'https://paypa1-support.com/login',
                      'https://bit.ly/3abcXYZ',
                      'https://example.com',
                    ].join('\n'))
                    setBatchError('')
                  }}
                >
                  Load 4 samples
                </button>
              </div>
              <textarea
                className="input min-h-[160px] resize-y font-mono text-xs leading-relaxed"
                placeholder={'https://example.com\nhttps://paypa1-verify.top/login\nhttps://bit.ly/3abcXYZ'}
                value={batchText}
                onChange={(e) => setBatchText(e.target.value)}
                aria-label="Bulk URLs, one per line"
              />
              {batchError && (
                <div className="mt-3 flex items-start gap-2 rounded-xl bg-red-500/10 px-3 py-2.5 text-sm text-red-700 dark:text-red-300" role="alert">
                  <CircleAlert size={16} className="mt-0.5 shrink-0" /> {batchError}
                </div>
              )}
              <div className="mt-4 flex items-center justify-between gap-3">
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => { setBatchText(''); setBatchReports([]); setBatchError('') }}
                  disabled={batchLoading || !batchText}
                >
                  Clear
                </button>
                <button type="button" className="btn-primary" onClick={() => void runBatch()} disabled={batchLoading}>
                  {batchLoading ? <><Loader2 size={16} className="animate-spin" /> Scanning batch…</> : <><Sparkles size={16} /> Scan all URLs</>}
                </button>
              </div>
            </div>

            {batchReports.length > 0 && (
              <div className="card animate-fade-up overflow-hidden">
                <div className="border-b px-5 py-3.5 text-xs font-bold uppercase tracking-wider muted" style={{ borderColor: 'var(--card-border)' }}>
                  Batch results ({batchReports.length})
                </div>
                <ul className="divide-y" style={{ borderColor: 'var(--card-border)' }}>
                  {batchReports.map((r) => (
                    <li key={r.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-mono text-xs">{r.input_preview}</p>
                        <p className="mt-0.5 text-[11px] muted">
                          {r.indicators.length} indicator(s) · score {r.risk_score}/100
                        </p>
                      </div>
                      <div className="flex items-center gap-2.5">
                        <RiskBadge classification={r.classification} size="sm" />
                        <Link to={`/results/${r.id}`} className="btn-ghost px-2.5 py-1.5 text-xs">
                          Report <ArrowRight size={13} />
                        </Link>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>

      <aside className="space-y-4">
        <div className="card p-5">
          <h2 className="text-sm font-bold">What gets checked</h2>
          <ul className="mt-4 space-y-3 text-xs leading-relaxed muted">
            <li className="flex gap-2"><Link2 size={15} className="mt-0.5 shrink-0 text-accent-500" /> Homograph/punycode tricks, typosquatting (<code className="font-mono">paypa1</code>) and brand impersonation</li>
            <li className="flex gap-2"><LockKeyhole size={15} className="mt-0.5 shrink-0 text-accent-500" /> HTTPS availability, HSTS and HTTPS→HTTP downgrades across redirects</li>
            <li className="flex gap-2"><Ban size={15} className="mt-0.5 shrink-0 text-accent-500" /> DNS answers that resolve to private, loopback or link-local addresses are blocked</li>
            <li className="flex gap-2"><AlertOctagon size={15} className="mt-0.5 shrink-0 text-accent-500" /> Reputation lookups with configured providers; failures are reported, never faked</li>
          </ul>
        </div>
        <div className="card border-amber-500/25 p-5">
          <h2 className="text-sm font-bold">Stay safe</h2>
          <p className="mt-2 text-xs leading-relaxed muted">
            This tool never opens the analysed page in your browser. A low score means no significant
            indicators were found — it is not a guarantee that the site is trustworthy.
          </p>
        </div>
      </aside>
    </div>
  )
}
