import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, CircleAlert } from 'lucide-react'
import { api, ApiError } from '../lib/api'
import type { HistoryDetail } from '../types'
import { ReportView } from '../components/ReportView'
import { TableSkeleton } from '../components/Skeleton'

export function Results() {
  const { id = '' } = useParams()
  const navigate = useNavigate()
  const [detail, setDetail] = useState<HistoryDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [rescanning, setRescanning] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    setLoading(true)
    setError('')
    api.getHistory(id)
      .then((data) => { if (active) setDetail(data) })
      .catch((err) => { if (active) setError(err instanceof ApiError ? err.message : 'Could not load this report.') })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [id])

  async function rescan() {
    if (!detail?.raw_content) {
      setError('Raw content was not retained for this record, so it cannot be rescanned. Run a new scan instead.')
      return
    }
    setRescanning(true)
    setError('')
    try {
      const response = detail.report.scan_type === 'url'
        ? await api.scanUrl(detail.raw_content)
        : await api.scanMessage(detail.raw_content)
      navigate(`/results/${response.report.id}`, { replace: true })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Rescan failed. Please try again.')
    } finally {
      setRescanning(false)
    }
  }

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight sm:text-3xl">Scan report</h1>
          <p className="mt-1 text-sm muted">Complete evidence, explanations and recommended actions</p>
        </div>
        <Link to="/history" className="btn-ghost"><ArrowLeft size={15} /> Back to history</Link>
      </div>

      {error && (
        <div className="mb-5 flex items-start gap-2 rounded-xl bg-red-500/10 px-4 py-3 text-sm text-red-700 dark:text-red-300" role="alert">
          <CircleAlert size={16} className="mt-0.5 shrink-0" /> {error}
        </div>
      )}

      {loading ? (
        <div className="card p-6"><TableSkeleton rows={6} /></div>
      ) : detail ? (
        <ReportView report={detail.report} onRescan={rescan} rescanning={rescanning} />
      ) : null}
    </div>
  )
}
