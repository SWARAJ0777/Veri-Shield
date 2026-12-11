import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, CircleHelp, History, LayoutDashboard, Link2, Menu,
  MessageSquareText, Moon, ScanSearch, ShieldCheck, Sun, X,
} from 'lucide-react'
import { api } from '../lib/api'
import type { PlatformStatus } from '../types'
import { useTheme } from '../context/ThemeContext'
import { InteractiveGridBackground } from './InteractiveGridBackground'

const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/scan/url', label: 'URL Scanner', icon: Link2 },
  { to: '/scan/message', label: 'Message Scanner', icon: MessageSquareText },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/help', label: 'Help & Settings', icon: CircleHelp },
]

function focusLater(id: string) {
  window.setTimeout(() => document.getElementById(id)?.focus(), 60)
}

export function Layout() {
  const { theme, toggle } = useTheme()
  const [menuOpen, setMenuOpen] = useState(false)
  const [status, setStatus] = useState<PlatformStatus | null>(null)
  const [offline, setOffline] = useState(false)
  const location = useLocation()
  const navigate = useNavigate()

  useEffect(() => {
    let active = true
    api.status()
      .then((s) => { if (active) { setStatus(s); setOffline(false) } })
      .catch(() => { if (active) setOffline(true) })
    return () => { active = false }
  }, [])

  useEffect(() => setMenuOpen(false), [location.pathname])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const el = event.target as HTMLElement | null
      const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)

      if (event.key === 'Escape') {
        setMenuOpen(false)
        el?.blur()
        return
      }
      if (typing) return

      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        navigate('/')
        focusLater('scan-input')
      } else if (event.key === '/') {
        event.preventDefault()
        navigate('/history')
        focusLater('history-search')
      } else if (event.key === '?') {
        event.preventDefault()
        navigate('/help')
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [navigate])

  return (
    <div className="min-h-screen">
      <InteractiveGridBackground />

      {/* Mobile header */}
      <header className="sticky top-0 z-40 flex items-center justify-between border-b px-4 py-3 backdrop-blur-xl lg:hidden"
        style={{ borderColor: 'var(--card-border)', background: 'color-mix(in srgb, var(--page) 86%, transparent)' }}>
        <button className="rounded-lg p-2" onClick={() => setMenuOpen(true)} aria-label="Open navigation">
          <Menu size={21} />
        </button>
        <Brand compact />
        <button className="rounded-lg p-2" onClick={toggle} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
          {theme === 'dark' ? <Sun size={19} /> : <Moon size={19} />}
        </button>
      </header>

      {/* Sidebar (desktop) / drawer (mobile) */}
      {menuOpen && (
        <button className="fixed inset-0 z-40 bg-slate-950/60 backdrop-blur-sm lg:hidden" onClick={() => setMenuOpen(false)} aria-label="Close navigation" />
      )}
      <aside className={`fixed inset-y-0 left-0 z-50 flex w-[264px] flex-col border-r p-5 transition-transform duration-300 lg:translate-x-0 ${
        menuOpen ? 'translate-x-0' : '-translate-x-full'
      }`}
        style={{ borderColor: 'var(--card-border)', background: 'color-mix(in srgb, var(--page) 92%, transparent)' }}>
        <div className="flex items-center justify-between">
          <Brand />
          <div className="flex items-center gap-1">
            <button className="hidden rounded-lg p-2 lg:inline-flex" onClick={toggle} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
              {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
            </button>
            <button className="rounded-lg p-2 lg:hidden" onClick={() => setMenuOpen(false)} aria-label="Close navigation">
              <X size={19} />
            </button>
          </div>
        </div>

        <nav className="mt-9 flex flex-col gap-1" aria-label="Main navigation">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `group flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                  isActive
                    ? 'bg-accent-500/12 text-accent-600 ring-1 ring-inset ring-accent-500/25 dark:text-accent-400'
                    : 'muted hover:bg-slate-500/10 hover:text-[color:var(--text)]'
                }`
              }
            >
              <Icon size={18} strokeWidth={1.9} />
              <span className="flex-1">{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto space-y-3">
          <div className="flex items-center justify-between rounded-xl border px-3 py-2 text-xs" style={{ borderColor: 'var(--card-border)' }}>
            <span className="flex items-center gap-2 font-medium">
              <span className={`h-2 w-2 rounded-full ${offline ? 'bg-red-500' : status ? 'animate-pulse bg-emerald-500' : 'bg-slate-400'}`} />
              {offline ? 'API offline' : status ? 'Engine online' : 'Connecting…'}
            </span>
            {status && (
              <span className="flex items-center gap-1 font-mono text-[10px] muted">
                <Activity size={11} />
                {status.providers.filter((p) => p.configured).length}/{status.providers.length} intel
              </span>
            )}
          </div>
          <NavLink to="/scan/url" className="btn-primary w-full">
            <ScanSearch size={17} /> New scan
          </NavLink>
          <div className="rounded-xl border p-3 text-xs leading-relaxed muted" style={{ borderColor: 'var(--card-border)' }}>
            <ShieldCheck size={16} className="mb-1.5 text-accent-500" />
            Evidence-based analysis. A clean result is never a guarantee of safety.
          </div>
        </div>
      </aside>

      <main className="px-4 pb-10 pt-6 sm:px-6 lg:ml-[264px] lg:px-8 lg:pt-8 xl:px-12">
        <div className="mx-auto w-full max-w-[1180px]">
          <Outlet />
          <footer className="mt-14 flex flex-col items-center justify-between gap-2 border-t pt-5 text-xs muted sm:flex-row"
            style={{ borderColor: 'var(--card-border)' }}>
            <span>PhishGuard · heuristic + threat-intelligence analysis</span>
            <span>Press <span className="kbd">Ctrl</span> + <span className="kbd">K</span> to scan · <span className="kbd">/</span> history · <span className="kbd">?</span> help</span>
          </footer>
        </div>
      </main>
    </div>
  )
}

function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <div className="relative grid h-9 w-9 place-items-center rounded-xl bg-gradient-to-br from-accent-400 to-emerald-700 text-white shadow-glow">
        <ShieldCheck size={20} strokeWidth={2.2} />
      </div>
      <div className="leading-tight">
        <div className="text-[15px] font-extrabold tracking-tight">Phish<span className="text-accent-500">Guard</span></div>
        {!compact && <div className="text-[10px] font-semibold uppercase tracking-[0.18em] muted">Threat analysis</div>}
      </div>
    </div>
  )
}
