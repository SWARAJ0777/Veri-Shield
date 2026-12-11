import { classificationDot, classificationStyles } from '../lib/format'
import type { Classification } from '../types'

export function RiskBadge({
  classification,
  size = 'md',
}: {
  classification: Classification
  size?: 'sm' | 'md' | 'lg'
}) {
  const padding = size === 'lg' ? 'px-3.5 py-1.5 text-sm' : size === 'sm' ? 'px-2 py-0.5 text-[11px]' : 'px-2.5 py-1 text-xs'
  return (
    <span className={`chip ring-1 ring-inset ${classificationStyles[classification]} ${padding}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${classificationDot[classification]}`} />
      {classification}
    </span>
  )
}
