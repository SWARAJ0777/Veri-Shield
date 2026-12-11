import { riskColor } from '../lib/format'

export function ScoreGauge({ score, size = 132, label = 'Risk score' }: { score: number; size?: number; label?: string }) {
  const color = riskColor(score)
  const stroke = 9
  const radius = (size - stroke) / 2
  const circumference = 2 * Math.PI * radius
  const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference

  return (
    <div className="flex flex-col items-center gap-2" role="img" aria-label={`${label}: ${score} out of 100`}>
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90" aria-hidden="true">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            strokeWidth={stroke}
            className="stroke-slate-300/30 dark:stroke-slate-700/50"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            strokeWidth={stroke}
            stroke={color}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset .7s cubic-bezier(.2,.8,.2,1)' }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-extrabold tracking-tight" style={{ color }}>{score}</span>
          <span className="text-[10px] font-semibold uppercase tracking-wider muted">/ 100</span>
        </div>
      </div>
      <span className="text-xs font-semibold muted">{label}</span>
    </div>
  )
}
