import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { FileCheck2, Laptop, RefreshCw, ScrollText, ShieldAlert, Users } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import { RiskScoreGauge } from '../../components/security/RiskScoreGauge'
import { StatCard } from '../../components/security/StatCard'
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SimulatedPostureBanner,
} from '../../components/security/StatePanels'
import type { AuditEventRead, DecisionLogRead } from '../../types/zeroTrust'

export function AdminOverviewPage() {
  const [counts, setCounts] = useState<{
    users: number | null
    devices: number | null
    enabledPolicies: number | null
    blockedDecisions: number | null
  }>({
    users: null,
    devices: null,
    enabledPolicies: null,
    blockedDecisions: null,
  })
  const [decisions, setDecisions] = useState<DecisionLogRead[]>([])
  const [events, setEvents] = useState<AuditEventRead[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadAdminOverview = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [users, devices, policies, decs, auditEvts] = await Promise.all([
        adminApi.listUsers(),
        adminApi.listAllDevices(),
        adminApi.listPolicies(true),
        adminApi.listAdminDecisions({ limit: 50 }),
        adminApi.listAuditEvents({ limit: 15 }),
      ])
      setCounts({
        users: users.length,
        devices: devices.length,
        enabledPolicies: policies.filter((p) => p.is_enabled).length,
        blockedDecisions: decs.filter((d) => d.outcome !== 'PERMIT').length,
      })
      setDecisions(decs)
      setEvents(auditEvts)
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
        void loadAdminOverview()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadAdminOverview])

  const meanRisk =
    decisions.length > 0
      ? Math.round(decisions.reduce((acc, d) => acc + d.risk_score, 0) / decisions.length)
      : null

  return (
    <div className="space-y-6">
      <SimulatedPostureBanner />

      {error ? (
        <ErrorState
          title="Administrator Authorization Required"
          message={error}
          onRetry={loadAdminOverview}
        />
      ) : null}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Registered Users"
          value={counts.users}
          hint="Live count from GET /api/v1/admin/users"
          icon={Users}
          tone="cyan"
        />
        <StatCard
          label="Registered Devices"
          value={counts.devices}
          hint="Simulated posture inventory (GET /admin/devices)"
          icon={Laptop}
          tone="emerald"
        />
        <StatCard
          label="Enabled Policies"
          value={counts.enabledPolicies}
          hint="Active rules from GET /api/v1/admin/policies"
          icon={FileCheck2}
          tone="amber"
        />
        <StatCard
          label="Denied / Step-Up Events"
          value={counts.blockedDecisions}
          hint="Recorded in GET /api/v1/admin/decisions"
          icon={ShieldAlert}
          tone="rose"
        />
      </section>

      {loading ? (
        <LoadingState message="Loading administrator telemetry from FastAPI…" />
      ) : (
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <RiskScoreGauge
            score={meanRisk}
            factors={decisions.slice(0, 6).map((d) => ({
              factor: `${d.resource_id}:${d.action}`,
              score: d.risk_score,
            }))}
            title="Platform Mean Risk Score (Latest Decisions)"
          />

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <ScrollText className="h-4 w-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-slate-100">
                  Recent Security Audit Events ({events.length})
                </h2>
              </div>
              <button
                type="button"
                onClick={() => void loadAdminOverview()}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
              >
                <RefreshCw className="h-3 w-3" />
                Refresh
              </button>
            </div>

            {events.length > 0 ? (
              <div className="mt-3 max-h-64 space-y-2 overflow-y-auto">
                {events.map((evt) => (
                  <div
                    key={evt.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-mono font-medium text-slate-200">
                        {evt.event_type}
                      </p>
                      <p className="truncate text-[11px] text-slate-400">
                        {evt.reason_code} · {new Date(evt.occurred_at).toLocaleString()}
                      </p>
                    </div>
                    <DecisionBadge
                      outcome={
                        evt.decision === 'PERMIT'
                          ? 'PERMIT'
                          : evt.decision === 'STEP_UP'
                            ? 'STEP_UP'
                            : 'DENY'
                      }
                    />
                  </div>
                ))}
              </div>
            ) : (
              <div className="mt-4">
                <EmptyState
                  title="No administrative telemetry loaded"
                  description="Sign in as an authorized ADMIN to inspect platform users, policies, and audit trails."
                  action={
                    <div className="flex flex-wrap justify-center gap-2">
                      <Link
                        to="/admin/policies"
                        className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
                      >
                        Policy Management
                      </Link>
                      <Link
                        to="/admin/audit-logs"
                        className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                      >
                        Audit Logs
                      </Link>
                    </div>
                  }
                />
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  )
}
