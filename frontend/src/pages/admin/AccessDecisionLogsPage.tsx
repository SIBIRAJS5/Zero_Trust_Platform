import { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import { DecisionDetailPanel } from '../../components/security/DecisionDetailPanel'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
} from '../../components/security/StatePanels'
import type { DecisionLogRead } from '../../types/zeroTrust'

export function AccessDecisionLogsPage() {
  const [decisions, setDecisions] = useState<DecisionLogRead[]>([])
  const [selected, setSelected] = useState<DecisionLogRead | null>(null)
  const [outcomeFilter, setOutcomeFilter] = useState<string>('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadDecisions = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const list = await adminApi.listAdminDecisions({
        outcome: outcomeFilter || undefined,
        limit: 100,
      })
      setDecisions(list)
      setSelected((curr) => curr ?? list[0] ?? null)
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setLoading(false)
    }
  }, [outcomeFilter])

  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) {
        void loadDecisions()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadDecisions])

  return (
    <div className="space-y-6">
      {error ? (
        <ErrorState
          title="Administrator Decision Log Error"
          message={error}
          onRetry={loadDecisions}
        />
      ) : null}

      {loading ? (
        <LoadingState message="Loading explainable decision logs from /api/v1/admin/decisions…" />
      ) : (
        <DataTableShell
          title="Zero Trust Access Decision Records"
          subtitle="GET /api/v1/admin/decisions · Complete PEP/PDP decision auditability"
          columns={[
            'Timestamp (UTC)',
            'Request ID',
            'User ID',
            'Device ID',
            'Resource',
            'Action',
            'Policy ID',
            'Risk',
            'Decision',
            'Reason Code',
          ]}
          toolbar={
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter decisions by outcome"
                value={outcomeFilter}
                onChange={(e) => setOutcomeFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Outcomes</option>
                <option value="PERMIT">ALLOW (PERMIT)</option>
                <option value="STEP_UP">STEP_UP</option>
                <option value="DENY">DENY</option>
              </select>
              <button
                type="button"
                onClick={() => void loadDecisions()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
            </div>
          }
          emptyTitle="No access decision records fetched"
          emptyDescription="Only authenticated ADMIN principals can inspect global authorization decisions."
        >
          {decisions.length > 0
            ? decisions.map((dec) => (
                <tr
                  key={dec.id}
                  onClick={() => setSelected(dec)}
                  className={`cursor-pointer transition hover:bg-slate-800/50 ${
                    selected?.id === dec.id ? 'bg-cyan-950/30' : ''
                  }`}
                >
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">
                    {new Date(dec.evaluated_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {dec.request_id?.slice(0, 12) ?? '—'}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {dec.user_id?.slice(0, 8) ?? '—'}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {dec.device_id?.slice(0, 8) ?? '—'}
                  </td>
                  <td className="px-4 py-3 font-medium text-slate-200">{dec.resource_id}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{dec.action}</td>
                  <td className="px-4 py-3 font-mono text-cyan-300">{dec.policy_id}</td>
                  <td className="px-4 py-3 font-semibold text-slate-200 tabular-nums">
                    {dec.risk_score}
                  </td>
                  <td className="px-4 py-3">
                    <DecisionBadge outcome={dec.outcome} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{dec.reason_code}</td>
                </tr>
              ))
            : null}
        </DataTableShell>
      )}

      <DecisionDetailPanel decision={selected} />
    </div>
  )
}
