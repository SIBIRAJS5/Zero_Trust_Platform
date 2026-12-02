import { AlertTriangle, CheckCircle2, HelpCircle, ShieldOff } from 'lucide-react'
import type {
  ComplianceStatus,
  DecisionOutcome,
  ResourceSensitivity,
} from '../../types/zeroTrust'

interface DecisionBadgeProps {
  outcome: DecisionOutcome | 'ALLOW'
  showRawOutcome?: boolean
}

export function DecisionBadge({ outcome, showRawOutcome = false }: DecisionBadgeProps) {
  if (outcome === 'PERMIT' || outcome === 'ALLOW') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold tracking-wide text-emerald-300">
        <CheckCircle2 className="h-3.5 w-3.5" />
        ALLOW{showRawOutcome && outcome === 'PERMIT' ? ' (PERMIT)' : ''}
      </span>
    )
  }

  if (outcome === 'STEP_UP') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold tracking-wide text-amber-300">
        <AlertTriangle className="h-3.5 w-3.5" />
        STEP_UP
      </span>
    )
  }

  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold tracking-wide text-rose-300">
      <ShieldOff className="h-3.5 w-3.5" />
      DENY
    </span>
  )
}

export function ComplianceBadge({ status }: { status: ComplianceStatus }) {
  if (status === 'COMPLIANT') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-300">
        <CheckCircle2 className="h-3 w-3" />
        COMPLIANT (Simulated)
      </span>
    )
  }
  if (status === 'NON_COMPLIANT') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-xs font-medium text-rose-300">
        <ShieldOff className="h-3 w-3" />
        NON_COMPLIANT (Simulated)
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/80 px-2 py-0.5 text-xs font-medium text-slate-300">
      <HelpCircle className="h-3 w-3" />
      UNKNOWN (Simulated)
    </span>
  )
}

export function SensitivityBadge({ level }: { level: ResourceSensitivity }) {
  const styles: Record<ResourceSensitivity, string> = {
    public: 'border-slate-600 bg-slate-800 text-slate-300',
    internal: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300',
    confidential: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
    restricted: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  }

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${styles[level]}`}
    >
      {level}
    </span>
  )
}

