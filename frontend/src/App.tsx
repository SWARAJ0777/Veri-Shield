import { BrowserRouter, Link, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import { ThemeProvider } from './context/ThemeContext'
import { ToastProvider } from './context/ToastContext'
import { Dashboard } from './pages/Dashboard'
import { HelpSettings } from './pages/HelpSettings'
import { History } from './pages/History'
import { MessageScanner } from './pages/MessageScanner'
import { Results } from './pages/Results'
import { UrlScanner } from './pages/UrlScanner'

export default function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <BrowserRouter>
          <Routes>
            <Route element={<Layout />}>
              <Route index element={<Dashboard />} />
              <Route path="scan/url" element={<UrlScanner />} />
              <Route path="scan/message" element={<MessageScanner />} />
              <Route path="results/:id" element={<Results />} />
              <Route path="history" element={<History />} />
              <Route path="help" element={<HelpSettings />} />
              <Route path="*" element={<NotFound />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </ThemeProvider>
  )
}

function NotFound() {
  return (
    <div className="card mx-auto max-w-lg p-10 text-center">
      <p className="font-mono text-5xl font-extrabold text-accent-500">404</p>
      <h1 className="mt-3 text-lg font-bold">Page not found</h1>
      <p className="mt-2 text-sm muted">That route does not exist.</p>
      <Link to="/" className="btn-primary mt-6">Go to dashboard</Link>
    </div>
  )
}
