import { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { authApi } from '../../api/authApi'
import { normalizeApiError } from '../../api/client'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import { DecisionDetailPanel } from '../../components/security/DecisionDetailPanel'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
} from '../../components/security/StatePanels'
import type { DecisionLogRead } from '../../types/zeroTrust'

export function AccessDecisionHistoryPage() {
  const [decisions, setDecisions] = useState<DecisionLogRead[]>([])
  const [selected, setSelected] = useState<DecisionLogRead | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadDecisions = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const list = await authApi.getMyDecisions(50)
      setDecisions(list)
      setSelected((curr) => curr ?? list[0] ?? null)
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setLoading(false)
    }
  }, [])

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
          title="Unable to Load Access Decision History"
          message={error}
          onRetry={loadDecisions}
        />
      ) : null}

      {loading ? (
        <LoadingState message="Loading access decision history from GET /api/v1/auth/decisions…" />
      ) : (
        <DataTableShell
          title="Access Decision History"
          subtitle="GET /api/v1/auth/decisions · Click any row to inspect explainable policy & context metadata"
          columns={[
            'Timestamp (UTC)',
            'Request ID',
            'Resource',
            'Action',
            'Policy ID',
            'Risk Score',
            'Decision',
            'Reason Code',
          ]}
          toolbar={
            <button
              type="button"
              onClick={() => void loadDecisions()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          }
          emptyTitle="No access decision records recorded yet"
          emptyDescription="Execute protected resource requests under /user/resources to generate live DecisionLog entries."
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
