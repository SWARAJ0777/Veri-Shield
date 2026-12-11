export function ResultSkeleton() {
  return (
    <div className="card relative mt-5 overflow-hidden p-5 sm:p-6" aria-busy="true" aria-label="Analysing">
      <div className="scan-beam" />
      <div className="flex items-center gap-4">
        <div className="skeleton h-20 w-20 rounded-full" />
        <div className="flex-1 space-y-3">
          <div className="skeleton h-5 w-40 rounded-lg" />
          <div className="skeleton h-3 w-64 max-w-full rounded" />
          <div className="skeleton h-3 w-48 max-w-full rounded" />
        </div>
      </div>
      <div className="mt-6 space-y-3">
        <div className="skeleton h-3 w-full rounded" />
        <div className="skeleton h-3 w-11/12 rounded" />
        <div className="skeleton h-3 w-4/5 rounded" />
      </div>
      <p className="mt-5 text-sm muted">Parsing, checking indicators and consulting available providers…</p>
    </div>
  )
}

export function TableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2" aria-busy="true">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="skeleton h-14 rounded-xl" />
      ))}
    </div>
  )
}
