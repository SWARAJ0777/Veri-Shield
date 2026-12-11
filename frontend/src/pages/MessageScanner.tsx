import { EyeOff, Fingerprint, Link2, MessageSquareText } from 'lucide-react'
import { ScanForm } from '../components/ScanForm'

export function MessageScanner() {
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
      <div>
        <div className="mb-6">
          <h1 className="text-2xl font-extrabold tracking-tight sm:text-3xl">Message scanner</h1>
          <p className="mt-2 text-sm muted">
            Check SMS, emails, WhatsApp messages or pasted text for social-engineering patterns.
          </p>
        </div>
        <ScanForm mode="message" />
      </div>

      <aside className="space-y-4">
        <div className="card p-5">
          <h2 className="text-sm font-bold">What gets checked</h2>
          <ul className="mt-4 space-y-3 text-xs leading-relaxed muted">
            <li className="flex gap-2"><Fingerprint size={15} className="mt-0.5 shrink-0 text-accent-500" /> Urgency, threats, prize claims and credential or payment requests</li>
            <li className="flex gap-2"><MessageSquareText size={15} className="mt-0.5 shrink-0 text-accent-500" /> Email header forensics (SPF/DKIM/DMARC, From vs Reply-To &amp; display-name spoofing)</li>
            <li className="flex gap-2"><Link2 size={15} className="mt-0.5 shrink-0 text-accent-500" /> Embedded and obfuscated links (hxxp, [.]) extracted and analysed independently</li>
            <li className="flex gap-2"><EyeOff size={15} className="mt-0.5 shrink-0 text-accent-500" /> Previews redact emails and phone numbers before storage</li>
          </ul>
        </div>
        <div className="card p-5">
          <h2 className="text-sm font-bold">Privacy note</h2>
          <p className="mt-2 text-xs leading-relaxed muted">
            Raw text is stored only when enabled in settings, so a record can be rescanned.
            Clear history at any time from the History page.
          </p>
        </div>
      </aside>
    </div>
  )
}
