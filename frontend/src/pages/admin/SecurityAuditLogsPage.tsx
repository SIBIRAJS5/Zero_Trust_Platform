import { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
} from '../../components/security/StatePanels'
import type { AuditEventRead } from '../../types/zeroTrust'

export function SecurityAuditLogsPage() {
  const [events, setEvents] = useState<AuditEventRead[]>([])
  const [eventTypeFilter, setEventTypeFilter] = useState('')
  const [decisionFilter, setDecisionFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadAuditEvents = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const rows = await adminApi.listAuditEvents({
        event_type: eventTypeFilter.trim() || undefined,
        decision: decisionFilter || undefined,
        limit: 100,
      })
      setEvents(rows)
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setLoading(false)
    }
  }, [eventTypeFilter, decisionFilter])

  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) {
        void loadAuditEvents()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadAuditEvents])

  return (
    <div className="space-y-6">
      {error ? (
        <ErrorState
          title="Security Audit Log Error"
          message={error}
          onRetry={loadAuditEvents}
        />
      ) : null}

      {loading ? (
        <LoadingState message="Loading immutable security audit logs from /api/v1/admin/audit-events…" />
      ) : (
        <DataTableShell
          title="Immutable Security Audit Trail"
          subtitle="GET /api/v1/admin/audit-events · Auth, MFA, device posture, session, and policy changes"
          columns={[
            'Timestamp (UTC)',
            'Request ID',
            'Event Type',
            'Actor User ID',
            'Resource',
            'Action',
            'Decision',
            'Reason Code',
          ]}
          toolbar={
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                placeholder="Filter event_type (e.g. AUTH_LOGIN_FAILED)"
                value={eventTypeFilter}
                onChange={(e) => setEventTypeFilter(e.target.value)}
                className="w-56 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
              />
              <select
                aria-label="Filter audit events by decision"
                value={decisionFilter}
                onChange={(e) => setDecisionFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Decisions</option>
                <option value="PERMIT">PERMIT</option>
                <option value="STEP_UP">STEP_UP</option>
                <option value="DENY">DENY</option>
              </select>
              <button
                type="button"
                onClick={() => void loadAuditEvents()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
            </div>
          }
          emptyTitle="No security audit records fetched"
          emptyDescription="Immutable, secret-redacted audit events load strictly from /api/v1/admin/audit-events with ADMIN verification enforced by FastAPI."
        >
          {events.length > 0
            ? events.map((evt) => (
                <tr key={evt.id} className="hover:bg-slate-950/50">
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">
                    {new Date(evt.occurred_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {evt.request_id?.slice(0, 12) ?? '—'}
                  </td>
                  <td className="px-4 py-3 font-mono font-semibold text-cyan-300">
                    {evt.event_type}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {evt.actor_user_id?.slice(0, 8) ?? '—'}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {evt.resource_type}
                    {evt.resource_id ? `:${evt.resource_id.slice(0, 16)}` : ''}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{evt.action}</td>
                  <td className="px-4 py-3">
                    <DecisionBadge
                      outcome={
                        evt.decision === 'PERMIT'
                          ? 'PERMIT'
                          : evt.decision === 'STEP_UP'
                            ? 'STEP_UP'
                            : 'DENY'
                      }
                    />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{evt.reason_code}</td>
                </tr>
              ))
            : null}
        </DataTableShell>
      )}
    </div>
  )
}
