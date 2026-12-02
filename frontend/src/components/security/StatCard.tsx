import type { LucideIcon } from 'lucide-react'

type StatTone = 'cyan' | 'emerald' | 'amber' | 'rose' | 'slate'

interface StatCardProps {
  label: string
  value: string | number | null
  hint: string
  icon: LucideIcon
  tone?: StatTone
}

const TONE_MAP: Record<StatTone, string> = {
  cyan: 'border-cyan-500/20 bg-cyan-500/10 text-cyan-300',
  emerald: 'border-emerald-500/20 bg-emerald-500/10 text-emerald-300',
  amber: 'border-amber-500/20 bg-amber-500/10 text-amber-300',
  rose: 'border-rose-500/20 bg-rose-500/10 text-rose-300',
  slate: 'border-slate-700 bg-slate-800 text-slate-300',
}

export function StatCard({
  label,
  value,
  hint,
  icon: Icon,
  tone = 'cyan',
}: StatCardProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 transition hover:border-slate-700">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
          <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-100 tabular-nums">
            {value === null ? '—' : value}
          </p>
        </div>
        <div className={`rounded-lg border p-2 ${TONE_MAP[tone]}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      <p className="mt-2 text-xs text-slate-400">{hint}</p>
    </div>
  )
}

