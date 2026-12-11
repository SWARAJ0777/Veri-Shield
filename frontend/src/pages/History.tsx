import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  CircleAlert, Download, Eye, Link2, MessageSquareText, RefreshCw, Search, Trash2, X,
} from 'lucide-react'
import { api, ApiError } from '../lib/api'
import { formatDate } from '../lib/format'
import { exportHistoryCsv } from '../lib/report'
import { useToast } from '../context/ToastContext'
import type { Classification, HistoryItem, ScanType } from '../types'
import { RiskBadge } from '../components/RiskBadge'
import { TableSkeleton } from '../components/Skeleton'

const PAGE_SIZE = 10
const CLASSIFICATIONS: (Classification | '')[] = ['', 'Safe', 'Suspicious', 'Malicious', 'Unknown']
const TYPES: (ScanType | '')[] = ['', 'url', 'message']

export function History() {
  const navigate = useNavigate()
  const { notify } = useToast()
  const [search, setSearch] = useState('')
  const [classification, setClassification] = useState('')
  const [scanType, setScanType] = useState('')
  const [offset, setOffset] = useState(0)
  const [items, setItems] = useState<HistoryItem[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busyId, setBusyId] = useState('')
  const [confirmDelete, setConfirmDelete] = useState<HistoryItem | null>(null)
  const [confirmClear, setConfirmClear] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const data = await api.listHistory({
        search,
        classification,
        scan_type: scanType,
        limit: PAGE_SIZE,
        offset,
      })
      setItems(data.items)
      setTotal(data.total)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load history.')
    } finally {
      setLoading(false)
    }
  }, [search, classification, scanType, offset])

  useEffect(() => { void load() }, [load])

  useEffect(() => { setOffset(0) }, [search, classification, scanType])

  async function remove(item: HistoryItem) {
    setBusyId(item.id)
    try {
      await api.deleteHistory(item.id)
      setConfirmDelete(null)
      notify('Scan record deleted', 'success')
      await load()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Delete failed.')
    } finally {
      setBusyId('')
    }
  }

  async function clear() {
    setBusyId('clear')
    try {
      await api.clearHistory()
      setConfirmClear(false)
      setOffset(0)
      notify('Scan history cleared', 'success')
      await load()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not clear history.')
    } finally {
      setBusyId('')
    }
  }

  async function rescan(item: HistoryItem) {
    setBusyId(item.id)
    setError('')
    try {
      if (!item.has_raw_content) {
        setError('Raw content was not retained for this record, so it cannot be rescanned. Run a new scan instead.')
        return
      }
      const detail = await api.getHistory(item.id)
      if (!detail.raw_content) throw new Error('Stored content is unavailable.')
      const response = item.scan_type === 'url'
        ? await api.scanUrl(detail.raw_content)
        : await api.scanMessage(detail.raw_content)
      navigate(`/results/${response.report.id}`)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : err instanceof Error ? err.message : 'Rescan failed.')
    } finally {
      setBusyId('')
    }
  }

  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const page = Math.floor(offset / PAGE_SIZE) + 1

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight sm:text-3xl">Scan history</h1>
          <p className="mt-1 text-sm muted">Search, review, rescan or remove previous results</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            className="btn-ghost"
            onClick={() => { exportHistoryCsv(items); notify(`Exported ${items.length} row(s) to CSV`, 'success') }}
            disabled={!items.length}
          >
            <Download size={15} /> Export CSV
          </button>
          <button className="btn-danger" onClick={() => setConfirmClear(true)} disabled={!total || busyId === 'clear'}>
            <Trash2 size={15} /> Clear history
          </button>
        </div>
      </div>

      <div className="card mb-5 flex flex-col gap-3 p-4 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" size={16} />
          <input
            id="history-search"
            className="input pl-9"
            placeholder="Search text, domain or scan ID…  ( / )"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            maxLength={200}
          />
        </div>
        <select className="input sm:w-44" value={classification} onChange={(event) => setClassification(event.target.value)} aria-label="Filter by classification">
          {CLASSIFICATIONS.map((value) => <option key={value} value={value}>{value || 'All classifications'}</option>)}
        </select>
        <select className="input sm:w-36" value={scanType} onChange={(event) => setScanType(event.target.value)} aria-label="Filter by scan type">
          {TYPES.map((value) => <option key={value} value={value}>{value === '' ? 'All types' : value === 'url' ? 'URL' : 'Message'}</option>)}
        </select>
        {(search || classification || scanType) && (
          <button className="btn-ghost" onClick={() => { setSearch(''); setClassification(''); setScanType('') }}>
            <X size={15} /> Reset
          </button>
        )}
      </div>

      {error && (
        <div className="mb-5 flex items-start gap-2 rounded-xl bg-red-500/10 px-4 py-3 text-sm text-red-700 dark:text-red-300" role="alert">
          <CircleAlert size={16} className="mt-0.5 shrink-0" /> {error}
        </div>
      )}

      <div className="card overflow-hidden">
        {loading ? (
          <div className="p-5"><TableSkeleton rows={6} /></div>
        ) : items.length ? (
          <>
            <div className="hidden grid-cols-[minmax(0,1fr)_120px_110px_160px] gap-3 border-b px-5 py-3 text-[11px] font-bold uppercase tracking-wider muted md:grid" style={{ borderColor: 'var(--card-border)' }}>
              <span>Content</span><span>Result</span><span>Score</span><span className="text-right">Actions</span>
            </div>
            <ul>
              {items.map((item) => (
                <li key={item.id} className="flex flex-col gap-3 border-b p-4 last:border-0 md:grid md:grid-cols-[minmax(0,1fr)_120px_110px_160px] md:items-center md:gap-3" style={{ borderColor: 'var(--card-border)' }}>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg bg-slate-500/10">
                        {item.scan_type === 'url' ? <Link2 size={14} /> : <MessageSquareText size={14} />}
                      </span>
                      <span className="truncate font-mono text-xs">{item.input_preview}</span>
                    </div>
                    <p className="mt-1 pl-9 text-[10px] muted">
                      {item.domain || (item.scan_type === 'url' ? 'URL' : 'Text')} · {formatDate(item.created_at)}
                    </p>
                  </div>
                  <div><RiskBadge classification={item.classification} size="sm" /></div>
                  <div className="text-sm font-bold">{item.risk_score}<span className="text-xs font-normal muted">/100</span></div>
                  <div className="flex flex-wrap gap-1.5 md:justify-end">
                    <Link to={`/results/${item.id}`} className="btn-ghost px-2.5 py-1.5 text-xs" title="View report"><Eye size={14} /> View</Link>
                    <button className="btn-ghost px-2.5 py-1.5 text-xs" onClick={() => void rescan(item)} disabled={busyId === item.id} title={item.has_raw_content ? 'Rescan' : 'Content not retained'}>
                      {busyId === item.id ? <RefreshCw size={14} className="animate-spin" /> : <RefreshCw size={14} />} Rescan
                    </button>
                    <button className="btn-danger px-2.5 py-1.5 text-xs" onClick={() => setConfirmDelete(item)} disabled={busyId === item.id} title="Delete"><Trash2 size={14} /></button>
                  </div>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center justify-between gap-3 border-t px-5 py-3 text-xs muted" style={{ borderColor: 'var(--card-border)' }}>
              <span>{total} record(s) · page {page} of {pages}</span>
              <div className="flex gap-2">
                <button className="btn-ghost px-3 py-1.5 text-xs" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Previous</button>
                <button className="btn-ghost px-3 py-1.5 text-xs" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
              </div>
            </div>
          </>
        ) : (
          <p className="py-14 text-center text-sm muted">No scans match your filters.</p>
        )}
      </div>

      {confirmDelete && (
        <ConfirmDialog
          title="Delete this scan?"
          text="This permanently removes the report from your history."
          confirmLabel="Delete"
          pending={busyId === confirmDelete.id}
          onCancel={() => setConfirmDelete(null)}
          onConfirm={() => void remove(confirmDelete)}
        />
      )}
      {confirmClear && (
        <ConfirmDialog
          title="Clear all history?"
          text={`This permanently deletes ${total} stored scan record(s). This cannot be undone.`}
          confirmLabel="Clear all"
          pending={busyId === 'clear'}
          onCancel={() => setConfirmClear(false)}
          onConfirm={() => void clear()}
        />
      )}
    </div>
  )
}

function ConfirmDialog({ title, text, confirmLabel, pending, onCancel, onConfirm }: {
  title: string
  text: string
  confirmLabel: string
  pending: boolean
  onCancel: () => void
  onConfirm: () => void
}) {
  return (
    <div className="fixed inset-0 z-[60] grid place-items-center bg-slate-950/60 p-4 backdrop-blur-sm" role="dialog" aria-modal="true">
      <div className="card w-full max-w-sm p-6">
        <h2 className="text-base font-bold">{title}</h2>
        <p className="mt-2 text-sm muted">{text}</p>
        <div className="mt-6 flex justify-end gap-2">
          <button className="btn-ghost" onClick={onCancel} disabled={pending}>Cancel</button>
          <button className="btn-danger" onClick={onConfirm} disabled={pending}>
            {pending ? <RefreshCw size={15} className="animate-spin" /> : <Trash2 size={15} />} {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
