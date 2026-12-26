import type { ReactNode } from 'react'
import { X } from 'lucide-react'
import type { Severity } from '../lib/types'

export const SEV_STYLES: Record<Severity, string> = {
  critical: 'bg-red-700 text-white',
  high: 'bg-orange-600 text-white',
  medium: 'bg-amber-500 text-slate-900',
  low: 'bg-blue-600 text-white',
  info: 'bg-slate-500 text-white',
}

export function SevPill({ sev }: { sev: Severity }) {
  return <span className={`inline-block rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${SEV_STYLES[sev]}`}>{sev}</span>
}

export function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`rounded-xl border border-slate-200 bg-white shadow-sm ${className}`}>{children}</div>
}

export function Button({
  children,
  onClick,
  variant = 'primary',
  disabled,
  type = 'button',
  title,
}: {
  children: ReactNode
  onClick?: () => void
  variant?: 'primary' | 'secondary' | 'ghost'
  disabled?: boolean
  type?: 'button' | 'submit'
  title?: string
}) {
  const v = {
    primary: 'bg-brand-600 text-white hover:bg-brand-700 disabled:bg-slate-300',
    secondary: 'border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:text-slate-400',
    ghost: 'text-brand-700 hover:bg-brand-50',
  }[variant]
  return (
    <button type={type} title={title} onClick={onClick} disabled={disabled} className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition disabled:cursor-not-allowed ${v}`}>
      {children}
    </button>
  )
}

export function ProgressCard({ phase, done, total, onCancel }: { phase: string; done: number; total: number; onCancel: () => void }) {
  return (
    <Card className="flex items-center gap-4 p-4">
      <div className="flex-1">
        <p className="text-sm font-medium text-slate-700">
          {phase}
          {total > 0 && ` · ${done} / ${total}`}
        </p>
        <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-100">
          <div
            className={`h-full bg-brand-500 transition-all ${total ? '' : 'w-1/3 animate-pulse'}`}
            style={total ? { width: `${Math.round((done / total) * 100)}%` } : undefined}
          />
        </div>
      </div>
      <Button variant="secondary" onClick={onCancel}>
        <X size={16} /> Cancel
      </Button>
    </Card>
  )
}
