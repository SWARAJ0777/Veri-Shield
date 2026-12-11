import { useEffect, useRef } from 'react'

type ParticleKind = 'symbol' | 'circle' | 'ring' | 'diamond' | 'triangle' | 'cross' | 'sparkle'

interface Particle {
  x: number
  y: number
  vx: number
  vy: number
  size: number
  rotation: number
  vr: number
  born: number
  life: number
  kind: ParticleKind
  symbol: string
  color: string
  maxAlpha: number
}

const GRID_SIZE = 42
const MAX_PARTICLES = 28
const SYMBOLS = ['+', '×', '÷', '=', '∑', '∞', '◈', '✦', '✧', '⋆', '△', '○', '□']
const KINDS: ParticleKind[] = ['symbol', 'symbol', 'symbol', 'circle', 'ring', 'diamond', 'triangle', 'cross', 'sparkle']
const MINT_COLORS = [
  '#10b981', // emerald-500
  '#059669', // emerald-600
  '#14b8a6', // teal-500
  '#34d399', // emerald-400
  '#2dd4bf', // teal-400
  '#0d9488', // teal-600
]

function easeOutBack(t: number): number {
  const c1 = 1.70158
  const c3 = c1 + 1
  return 1 + c3 * Math.pow(t - 1, 3) + c1 * Math.pow(t - 1, 2)
}

function drawParticle(ctx: CanvasRenderingContext2D, p: Particle, progress: number) {
  // Pop-in scale during first 22% of lifetime, then gentle settle
  const popT = Math.min(1, progress / 0.22)
  const scale = progress < 0.22 ? 0.35 + 0.75 * easeOutBack(popT) : 1.1 - 0.15 * ((progress - 0.22) / 0.78)

  // Smooth fade-in then fade-out
  const alpha = progress < 0.12
    ? (progress / 0.12) * p.maxAlpha
    : Math.max(0, (1 - Math.pow((progress - 0.12) / 0.88, 1.5)) * p.maxAlpha)

  if (alpha <= 0.01) return

  ctx.save()
  ctx.translate(p.x, p.y)
  ctx.rotate(p.rotation)
  ctx.scale(scale, scale)
  ctx.globalAlpha = alpha
  ctx.strokeStyle = p.color
  ctx.fillStyle = p.color
  ctx.lineWidth = 1.6
  ctx.lineCap = 'round'
  ctx.lineJoin = 'round'

  const r = p.size * 0.5

  switch (p.kind) {
    case 'circle':
      ctx.beginPath()
      ctx.arc(0, 0, r * 0.55, 0, Math.PI * 2)
      ctx.fill()
      break
    case 'ring':
      ctx.beginPath()
      ctx.arc(0, 0, r * 0.75, 0, Math.PI * 2)
      ctx.stroke()
      break
    case 'diamond':
      ctx.beginPath()
      ctx.moveTo(0, -r)
      ctx.lineTo(r * 0.8, 0)
      ctx.lineTo(0, r)
      ctx.lineTo(-r * 0.8, 0)
      ctx.closePath()
      ctx.stroke()
      break
    case 'triangle':
      ctx.beginPath()
      ctx.moveTo(0, -r * 0.9)
      ctx.lineTo(r * 0.85, r * 0.7)
      ctx.lineTo(-r * 0.85, r * 0.7)
      ctx.closePath()
      ctx.stroke()
      break
    case 'cross':
      ctx.beginPath()
      ctx.moveTo(-r * 0.7, 0)
      ctx.lineTo(r * 0.7, 0)
      ctx.moveTo(0, -r * 0.7)
      ctx.lineTo(0, r * 0.7)
      ctx.stroke()
      break
    case 'sparkle':
      ctx.beginPath()
      ctx.moveTo(0, -r)
      ctx.quadraticCurveTo(0, 0, r, 0)
      ctx.quadraticCurveTo(0, 0, 0, r)
      ctx.quadraticCurveTo(0, 0, -r, 0)
      ctx.quadraticCurveTo(0, 0, 0, -r)
      ctx.closePath()
      ctx.fill()
      break
    case 'symbol':
    default:
      ctx.font = `600 ${Math.round(p.size)}px "JetBrains Mono", "Inter", system-ui, sans-serif`
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'
      ctx.fillText(p.symbol, 0, 0)
      break
  }

  ctx.restore()
}

export function InteractiveGridBackground() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return

    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    const finePointer = window.matchMedia?.('(pointer: fine)').matches
    if (reducedMotion || !finePointer) return

    const ctx = canvas.getContext('2d')
    if (!ctx) return

    let width = window.innerWidth
    let height = window.innerHeight
    let dpr = Math.min(window.devicePixelRatio || 1, 2)

    const resize = () => {
      width = window.innerWidth
      height = window.innerHeight
      dpr = Math.min(window.devicePixelRatio || 1, 2)
      canvas.width = Math.floor(width * dpr)
      canvas.height = Math.floor(height * dpr)
      canvas.style.width = `${width}px`
      canvas.style.height = `${height}px`
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    resize()
    window.addEventListener('resize', resize, { passive: true })

    const particles: Particle[] = []
    let rafId = 0
    let lastSpawnTime = 0
    let lastX = -999
    let lastY = -999

    const render = (now: number) => {
      ctx.clearRect(0, 0, width, height)

      for (let i = particles.length - 1; i >= 0; i--) {
        const p = particles[i]
        const elapsed = now - p.born
        if (elapsed >= p.life) {
          particles.splice(i, 1)
          continue
        }
        const progress = elapsed / p.life
        p.x += p.vx
        p.y += p.vy
        p.vx *= 0.985
        p.vy *= 0.985
        p.rotation += p.vr
        drawParticle(ctx, p, progress)
      }

      if (particles.length > 0) {
        rafId = window.requestAnimationFrame(render)
      } else {
        rafId = 0
      }
    }

    const spawnAt = (x: number, y: number, now: number) => {
      const count = Math.random() < 0.35 ? 2 : 1
      for (let i = 0; i < count; i++) {
        if (particles.length >= MAX_PARTICLES) particles.shift()

        // Bias slightly toward nearest grid line or intersection for organic grid-tied feel
        const nearestGridX = Math.round(x / GRID_SIZE) * GRID_SIZE
        const nearestGridY = Math.round(y / GRID_SIZE) * GRID_SIZE
        const snapToLine = Math.random() < 0.45
        const baseX = snapToLine ? x * 0.55 + nearestGridX * 0.45 : x
        const baseY = snapToLine ? y * 0.55 + nearestGridY * 0.45 : y

        const angle = Math.random() * Math.PI * 2
        const speed = 0.25 + Math.random() * 0.75
        const jitter = 18

        particles.push({
          x: baseX + (Math.random() - 0.5) * jitter,
          y: baseY + (Math.random() - 0.5) * jitter,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed - 0.35,
          size: 11 + Math.random() * 11,
          rotation: (Math.random() - 0.5) * 0.8,
          vr: (Math.random() - 0.5) * 0.035,
          born: now,
          life: 680 + Math.random() * 420,
          kind: KINDS[Math.floor(Math.random() * KINDS.length)],
          symbol: SYMBOLS[Math.floor(Math.random() * SYMBOLS.length)],
          color: MINT_COLORS[Math.floor(Math.random() * MINT_COLORS.length)],
          maxAlpha: 0.45 + Math.random() * 0.35,
        })
      }

      if (!rafId) {
        rafId = window.requestAnimationFrame(render)
      }
    }

    const onPointerMove = (event: PointerEvent) => {
      if (event.pointerType === 'touch') return
      const now = performance.now()
      const dx = event.clientX - lastX
      const dy = event.clientY - lastY
      const dist = Math.hypot(dx, dy)

      // Check proximity to a 42px grid line (within 13px) or regular movement
      const modX = event.clientX % GRID_SIZE
      const modY = event.clientY % GRID_SIZE
      const nearGrid = Math.min(modX, GRID_SIZE - modX) <= 13 || Math.min(modY, GRID_SIZE - modY) <= 13

      if (now - lastSpawnTime < (nearGrid ? 52 : 95) || dist < 18) return

      lastSpawnTime = now
      lastX = event.clientX
      lastY = event.clientY
      spawnAt(event.clientX, event.clientY, now)
    }

    window.addEventListener('pointermove', onPointerMove, { passive: true })

    return () => {
      window.removeEventListener('resize', resize)
      window.removeEventListener('pointermove', onPointerMove)
      if (rafId) window.cancelAnimationFrame(rafId)
    }
  }, [])

  return (
    <>
      <div className="app-backdrop" aria-hidden="true" />
      <canvas
        ref={canvasRef}
        className="pointer-events-none fixed inset-0 z-[-1]"
        aria-hidden="true"
      />
    </>
  )
}
