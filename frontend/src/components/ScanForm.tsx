import { useEffect, useMemo, useRef, useState, type DragEvent, type FormEvent, type KeyboardEvent } from 'react'
import {
  CircleAlert, Eye, FileUp, FlaskConical, Link2, Loader2, MessageSquareText,
  QrCode, ScanLine, ShieldCheck, Sparkles,
} from 'lucide-react'
import { api, ApiError } from '../lib/api'
import { parseEmlContent } from '../lib/eml'
import { decodeQrFromFile } from '../lib/qr'
import { useToast } from '../context/ToastContext'
import type { Report, ScanType } from '../types'
import { ResultSkeleton } from './Skeleton'
import { ResultSummary } from './ResultSummary'

interface ScanFormProps {
  mode: ScanType
  initialValue?: string
  onScanned?: (report: Report) => void
  compact?: boolean
}

const HINTS: Record<ScanType, string[]> = {
  url: [
    'Add https:// or just paste a domain',
    'Shortened links are checked for redirects',
    'Private / internal addresses are blocked',
  ],
  message: [
    'Paste SMS, email, headers or chat text',
    'Links inside text are analysed separately',
    'Personal data is redacted in previews',
  ],
}

const SAMPLES: Record<ScanType, { label: string; value: string }[]> = {
  url: [
    {
      label: 'Brand impersonation',
      value: 'https://paypal-secure.login-verification.top/verify?email=user@example.com',
    },
    {
      label: 'Typosquatting',
      value: 'https://paypa1-support.com/account/update',
    },
    {
      label: 'Shortener',
      value: 'https://bit.ly/3abcXYZ',
    },
    {
      label: 'Clean example',
      value: 'https://example.com',
    },
  ],
  message: [
    {
      label: 'Prize & credential scam',
      value: 'DEAR USER: Congratulations! You have won a cash prize. Wire transfer a processing fee and confirm your account password and OTP immediately. Act now, urgent!',
    },
    {
      label: 'Spoofed email headers',
      value: 'From: "PayPal Security" <alerts@random-mailer.top>\nReply-To: collect@scam-inbox.xyz\nAuthentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\nSubject: Urgent: Verify your account within 24 hours\n\nDear Customer, your account will be suspended. Click hxxps://paypa1-verify[.]top/login to confirm your password.',
    },
    {
      label: 'Benign note',
      value: 'Hey team, the architecture review has been moved to 3:30 PM in Room 4B. See you there!',
    },
  ],
}

export function ScanForm({ mode, initialValue = '', onScanned, compact = false }: ScanFormProps) {
  const { notify } = useToast()
  const [value, setValue] = useState(initialValue)
  const [saveHistory, setSaveHistory] = useState(true)
  const [loading, setLoading] = useState(false)
  const [decodingQr, setDecodingQr] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [error, setError] = useState('')
  const [report, setReport] = useState<Report | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => setValue(initialValue), [initialValue])

  const isUrl = mode === 'url'

  async function handleQrFile(file: File) {
    setDecodingQr(true)
    setError('')
    try {
      const decoded = await decodeQrFromFile(file)
      setValue(decoded)
      notify('QR code decoded — ready to scan', 'success')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not decode QR code.')
    } finally {
      setDecodingQr(false)
    }
  }

  async function handleEmlFile(file: File) {
    setError('')
    try {
      const text = await file.text()
      const parsed = parseEmlContent(text)
      if (!parsed) throw new Error('The selected file appears to be empty.')
      setValue(parsed)
      notify(`Loaded ${file.name} for analysis`, 'success')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read email file.')
    }
  }

  function onDrop(event: DragEvent<HTMLFormElement>) {
    event.preventDefault()
    setDragging(false)
    const file = event.dataTransfer.files?.[0]
    if (!file) return
    if (isUrl && file.type.startsWith('image/')) {
      void handleQrFile(file)
    } else if (!isUrl) {
      void handleEmlFile(file)
    }
  }

  const previewSignals = useMemo(() => {
    const trimmed = value.trim()
    if (!trimmed) return null
    if (isUrl) {
      const hasScheme = /^https?:\/\//i.test(trimmed)
      const hasAt = trimmed.includes('@')
      const hasQuery = trimmed.includes('?')
      return [
        `${trimmed.length} chars`,
        hasScheme ? 'explicit scheme' : 'auto https://',
        ...(hasAt ? ['userinfo (@) detected'] : []),
        ...(hasQuery ? ['query params'] : []),
      ]
    }
    const urlMatches = trimmed.match(/(?:https?|hxxps?):\/\/[^\s]+|www\.[^\s]+/gi) || []
    const hasHeaders = /^(From|Reply-To|Authentication-Results):/im.test(trimmed)
    const hasObfuscation = /hxxp|\[\.\]|\(\.\)/i.test(trimmed)
    return [
      `${trimmed.length} chars`,
      `${urlMatches.length} link(s) spotted`,
      ...(hasHeaders ? ['email headers detected'] : []),
      ...(hasObfuscation ? ['obfuscated links'] : []),
    ]
  }, [value, isUrl])

  async function submit(event?: FormEvent) {
    event?.preventDefault()
    if (!value.trim()) {
      setError(`Please ${isUrl ? 'enter a URL' : 'paste a message'} to analyse.`)
      return
    }
    setLoading(true)
    setError('')
    setReport(null)
    try {
      const response = isUrl
        ? await api.scanUrl(value, saveHistory)
        : await api.scanMessage(value, saveHistory)
      setReport(response.report)
      onScanned?.(response.report)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'The scan could not be completed. Please try again.')
    } finally {
      setLoading(false)
    }
  }

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement | HTMLInputElement>) {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault()
      void submit()
    }
  }

  return (
    <div>
      <form
        onSubmit={submit}
        onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        className={`card relative overflow-hidden p-5 sm:p-6 ${dragging ? 'ring-2 ring-accent-500 border-accent-500' : ''}`}
      >
        {loading && <div className="scan-beam" aria-hidden="true" />}
        <input
          ref={fileInputRef}
          type="file"
          accept={isUrl ? 'image/*' : '.eml,.txt,message/rfc822,text/plain'}
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0]
            e.target.value = ''
            if (!file) return
            if (isUrl) void handleQrFile(file)
            else void handleEmlFile(file)
          }}
        />

        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-accent-500/12 text-accent-600 dark:text-accent-400">
              {isUrl ? <Link2 size={17} /> : <MessageSquareText size={17} />}
            </span>
            <div>
              <h2 className="text-sm font-bold">{isUrl ? 'Analyse a link' : 'Analyse a message or email'}</h2>
              <p className="text-xs muted">
                {isUrl ? 'Domain, typosquatting, redirect and reputation checks' : 'Language patterns, email headers and embedded links'}
              </p>
            </div>
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs muted select-none">
            <input
              type="checkbox"
              checked={saveHistory}
              onChange={(e) => setSaveHistory(e.target.checked)}
              className="h-3.5 w-3.5 rounded accent-[#16c8a8]"
            />
            Save to history
          </label>
        </div>

        {/* Sample presets */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 text-[11px] font-semibold muted">
            <FlaskConical size={12} /> Try sample:
          </span>
          {SAMPLES[mode].map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => { setValue(sample.value); setError(''); setReport(null) }}
              className="rounded-lg border px-2 py-1 text-[11px] font-medium muted transition hover:border-accent-500/40 hover:bg-accent-500/10 hover:text-[color:var(--text)]"
              style={{ borderColor: 'var(--card-border)' }}
            >
              {sample.label}
            </button>
          ))}
        </div>

        {isUrl ? (
          <div className="relative">
            <ScanLine className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" size={17} />
            <input
              id="scan-input"
              className="input pl-10 font-mono text-[13px]"
              placeholder="https://suspicious-site.example/verify"
              value={value}
              onChange={(event) => setValue(event.target.value)}
              onKeyDown={onKeyDown}
              maxLength={2048}
              autoComplete="off"
              spellCheck={false}
              aria-label="URL to analyse"
            />
          </div>
        ) : (
          <textarea
            id="scan-input"
            className="input min-h-[170px] resize-y font-mono text-[13px] leading-relaxed"
            placeholder={'Paste the suspicious message or raw email headers here…\n\nExample: "URGENT: your account will be closed. Verify your password at ..."'}
            value={value}
            onChange={(event) => setValue(event.target.value)}
            onKeyDown={onKeyDown}
            maxLength={20000}
            aria-label="Message to analyse"
          />
        )}

        {previewSignals && (
          <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="inline-flex items-center gap-1 muted"><Eye size={11} /> Live preview:</span>
            {previewSignals.map((sig) => (
              <span key={sig} className="rounded-md bg-slate-500/10 px-2 py-0.5 font-mono text-[10px] muted">
                {sig}
              </span>
            ))}
          </div>
        )}

        {error && (
          <div className="mt-3 flex items-start gap-2 rounded-xl bg-red-500/10 px-3 py-2.5 text-sm text-red-700 dark:text-red-300" role="alert">
            <CircleAlert size={16} className="mt-0.5 shrink-0" /> {error}
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <button className="btn-ghost" type="button" onClick={() => { setValue(''); setReport(null); setError('') }} disabled={loading || !value}>
              Clear
            </button>
            <button
              className="btn-ghost"
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={loading || decodingQr}
              title={isUrl ? 'Upload or drop a QR code image' : 'Upload or drop an .eml or .txt file'}
            >
              {isUrl ? <QrCode size={15} /> : <FileUp size={15} />}
              {decodingQr ? 'Decoding…' : isUrl ? 'Scan QR image' : 'Upload .eml'}
            </button>
            <span className="hidden text-[11px] muted sm:inline">
              <span className="kbd">Ctrl</span> + <span className="kbd">Enter</span> to run
            </span>
          </div>
          <button className="btn-primary" type="submit" disabled={loading}>
            {loading ? <><Loader2 size={16} className="animate-spin" /> Analysing…</> : <><Sparkles size={16} /> Run scan</>}
          </button>
        </div>

        {!compact && (
          <div className="mt-5 flex flex-wrap gap-x-5 gap-y-2 border-t pt-4 text-xs muted" style={{ borderColor: 'var(--card-border)' }}>
            {HINTS[mode].map((hint) => (
              <span key={hint} className="inline-flex items-center gap-1.5"><ShieldCheck size={13} className="text-accent-500" /> {hint}</span>
            ))}
          </div>
        )}
      </form>

      {loading && <ResultSkeleton />}
      {report && <ResultSummary report={report} />}
    </div>
  )
}
