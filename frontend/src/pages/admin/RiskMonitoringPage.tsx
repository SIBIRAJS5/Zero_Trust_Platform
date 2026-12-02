import { useCallback, useEffect, useState } from 'react'
import { Activity, AlertTriangle, RefreshCw, ShieldAlert } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { AdminReauthPanel } from '../../components/security/AdminReauthModal'
import { RiskScoreGauge } from '../../components/security/RiskScoreGauge'
import { StatCard } from '../../components/security/StatCard'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
} from '../../components/security/StatePanels'
import type { DecisionLogRead, SessionRead } from '../../types/zeroTrust'

export function RiskMonitoringPage() {
  const [sessions, setSessions] = useState<SessionRead[]>([])
  const [decisions, setDecisions] = useState<DecisionLogRead[]>([])
  const [loading, setLoading] = useState(true)
  const [reauthNeeded, setReauthNeeded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const loadRiskTelemetry = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [sessList, decList] = await Promise.all([
        adminApi.listSessions(false),
        adminApi.listAdminDecisions({ limit: 100 }),
      ])
      setSessions(sessList)
      setDecisions(decList)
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
        void loadRiskTelemetry()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadRiskTelemetry])

  async function handleElevateRisk(sessionId: string, adjustment: number) {
    setError(null)
    setNotice(null)
    try {
      await adminApi.updateSessionRisk(sessionId, {
        risk_adjustment: adjustment,
        reason: adjustment > 0 ? 'Admin security anomaly flagged' : 'Risk cleared by admin',
        invalidate_mfa: adjustment >= 30,
      })
      setNotice(`Session ${sessionId.slice(0, 8)}… risk adjustment set to ${adjustment}.`)
      await loadRiskTelemetry()
    } catch (err) {
      const normalized = normalizeApiError(err)
      if (normalized.errorCode === 'REAUTHENTICATION_REQUIRED') {
        setReauthNeeded(true)
      }
      setError(`${normalized.errorCode}: ${normalized.message}`)
    }
  }

  async function handleRevokeSession(sessionId: string) {
    setError(null)
    setNotice(null)
    try {
      await adminApi.revokeSession(sessionId, 'high_risk_session_revoked')
      setReauthNeeded(false)
      setNotice(`Revoked session ${sessionId.slice(0, 8)}… immediately.`)
      await loadRiskTelemetry()
    } catch (err) {
      const normalized = normalizeApiError(err)
      if (normalized.errorCode === 'REAUTHENTICATION_REQUIRED') {
        setReauthNeeded(true)
      }
      setError(`${normalized.errorCode}: ${normalized.message}`)
    }
  }

  const meanRisk =
    decisions.length > 0
      ? Math.round(decisions.reduce((sum, d) => sum + d.risk_score, 0) / decisions.length)
      : null
  const mediumCount = decisions.filter((d) => d.risk_score >= 31 && d.risk_score <= 60).length
  const highCount = decisions.filter((d) => d.risk_score >= 61).length

  return (
    <div className="space-y-6">
      <AdminReauthPanel
        requiredNotice={reauthNeeded}
        onReauthenticated={() => {
          setReauthNeeded(false)
          setError(null)
        }}
      />

      {error ? (
        <ErrorState title="Risk Monitoring Error" message={error} onRetry={loadRiskTelemetry} />
      ) : null}

      {notice ? (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          {notice}
        </div>
      ) : null}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Mean Evaluated Risk"
          value={meanRisk}
          hint="Computed from live FastAPI DecisionLog scores"
          icon={Activity}
          tone="cyan"
        />
        <StatCard
          label="Medium-Risk Decisions (31–60)"
          value={decisions.length > 0 ? mediumCount : null}
          hint="Eligible for step-up authentication"
          icon={AlertTriangle}
          tone="amber"
        />
        <StatCard
          label="High-Risk Decisions (61–100)"
          value={decisions.length > 0 ? highCount : null}
          hint="Subject to DENY or strict verification"
          icon={ShieldAlert}
          tone="rose"
        />
      </section>

      <RiskScoreGauge
        score={meanRisk}
        factors={decisions.slice(0, 8).map((d) => ({
          factor: `${d.resource_id}:${d.action}`,
          score: d.risk_score,
        }))}
        title="Server-Computed Request Risk Distribution (Project Thresholds)"
      />

      {loading ? (
        <LoadingState message="Loading sessions from /api/v1/admin/sessions…" />
      ) : (
        <DataTableShell
          title="Server-Side Sessions & Risk Adjustments"
          subtitle="GET /api/v1/admin/sessions · POST /api/v1/auth/sessions/{session_id}/risk"
          columns={[
            'Session ID',
            'User ID',
            'Expires At',
            'MFA Verified',
            'Risk Adjustment',
            'Status',
            'Actions',
          ]}
          toolbar={
            <button
              type="button"
              onClick={() => void loadRiskTelemetry()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          }
          emptyTitle="No active session risk data loaded"
          emptyDescription="Sign in as ADMIN to monitor sessions, dynamically adjust risk scores, or revoke compromised sessions."
        >
          {sessions.length > 0
            ? sessions.map((sess) => (
                <tr key={sess.id} className="hover:bg-slate-950/50">
                  <td className="px-4 py-3 font-mono text-slate-300">{sess.id.slice(0, 8)}…</td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {sess.user_id.slice(0, 8)}…
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">
                    {new Date(sess.expires_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {sess.mfa_verified_at ? 'Yes' : 'No'}
                  </td>
                  <td className="px-4 py-3 font-semibold text-amber-300 tabular-nums">
                    +{sess.risk_adjustment}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {sess.is_revoked ? `REVOKED (${sess.revoked_reason ?? ''})` : 'ACTIVE'}
                  </td>
                  <td className="px-4 py-3">
                    {!sess.is_revoked ? (
                      <div className="flex flex-wrap gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleElevateRisk(sess.id, 45)}
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-200 hover:bg-amber-500/20"
                        >
                          +45 Risk
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleRevokeSession(sess.id)}
                          className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20"
                        >
                          Revoke
                        </button>
                      </div>
                    ) : null}
                  </td>
                </tr>
              ))
            : null}
        </DataTableShell>
      )}
    </div>
  )
}
