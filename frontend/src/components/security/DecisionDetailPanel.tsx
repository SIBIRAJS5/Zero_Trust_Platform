import { FileSearch } from 'lucide-react'
import type { DecisionLogRead } from '../../types/zeroTrust'
import { DecisionBadge } from './DecisionBadge'

export function DecisionDetailPanel({
  decision,
  emptyNote = 'Select any decision row (or execute a protected request once connected) to inspect its policy ID, risk score, reason code, and context summary.',
}: {
  decision: DecisionLogRead | null
  emptyNote?: string
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <FileSearch className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-100">
            Explainable Access Decision Details
          </h3>
        </div>
        {decision ? <DecisionBadge outcome={decision.outcome} showRawOutcome /> : null}
      </div>

      {decision ? (
        <dl className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
          <div className="rounded-lg bg-slate-950/70 p-3">
            <dt className="text-slate-400">Request ID</dt>
            <dd className="mt-1 font-mono text-slate-200">{decision.request_id ?? '—'}</dd>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <dt className="text-slate-400">Policy ID</dt>
            <dd className="mt-1 font-mono text-cyan-300">{decision.policy_id}</dd>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <dt className="text-slate-400">Reason Code</dt>
            <dd className="mt-1 font-mono text-slate-200">{decision.reason_code}</dd>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <dt className="text-slate-400">Resource & Action</dt>
            <dd className="mt-1 font-medium text-slate-200">
              {decision.resource_id} · {decision.action}
            </dd>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <dt className="text-slate-400">Risk Score</dt>
            <dd className="mt-1 font-semibold text-slate-100 tabular-nums">
              {decision.risk_score} / 100
            </dd>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3">
            <dt className="text-slate-400">Evaluated Timestamp</dt>
            <dd className="mt-1 font-mono text-slate-300 tabular-nums">{decision.evaluated_at}</dd>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3 sm:col-span-2 lg:col-span-3">
            <dt className="text-slate-400">Context Summary</dt>
            <dd className="mt-1.5 overflow-x-auto font-mono text-[11px] text-slate-300">
              {JSON.stringify(decision.context_summary, null, 2)}
            </dd>
          </div>
        </dl>
      ) : (
        <div className="mt-4 rounded-lg border border-dashed border-slate-800 bg-slate-950/50 p-4 text-xs text-slate-400">
          <p>{emptyNote}</p>
          <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-slate-500 sm:grid-cols-4">
            <span>• Request ID: —</span>
            <span>• Policy ID: —</span>
            <span>• Reason Code: —</span>
            <span>• Risk Score: —</span>
          </div>
        </div>
      )}
    </div>
  )
}

