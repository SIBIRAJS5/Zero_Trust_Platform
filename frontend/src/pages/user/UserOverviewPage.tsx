import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { KeyRound, Laptop, ShieldCheck, Timer } from 'lucide-react'
import { authApi } from '../../api/authApi'
import { normalizeApiError } from '../../api/client'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import { DecisionDetailPanel } from '../../components/security/DecisionDetailPanel'
import { RiskScoreGauge } from '../../components/security/RiskScoreGauge'
import { StatCard } from '../../components/security/StatCard'
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SimulatedPostureBanner,
} from '../../components/security/StatePanels'
import { useAuth } from '../../context/AuthContext'
import type { DecisionLogRead, SessionRead } from '../../types/zeroTrust'

export function UserOverviewPage() {
  const { principal, devices, refreshSession, logout } = useAuth()
  const [sessions, setSessions] = useState<SessionRead[]>([])
  const [decisions, setDecisions] = useState<DecisionLogRead[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadOverview = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      await refreshSession()
      const [sessList, decisionList] = await Promise.all([
        authApi.getMySessions(),
        authApi.getMyDecisions(10),
      ])
      setSessions(sessList)
      setDecisions(decisionList)
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setLoading(false)
    }
  }, [refreshSession])

  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) {
        void loadOverview()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadOverview])

  if (loading && !principal) {
    return <LoadingState message="Loading authenticated principal from FastAPI…" />
  }

  const latestDecision = decisions[0] ?? null
  const currentSession = sessions.find((s) => s.id === principal?.session_id) ?? sessions[0]
  const compliantCount = devices.filter((d) => d.compliance_status === 'COMPLIANT').length

  return (
    <div className="space-y-6">
      <SimulatedPostureBanner />

      {error ? (
        <ErrorState
          title="Authentication or Session Required"
          message={error}
          onRetry={loadOverview}
        />
      ) : null}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Authenticated Role"
          value={principal ? principal.role : null}
          hint="Server-verified from GET /api/v1/auth/me"
          icon={ShieldCheck}
          tone="cyan"
        />
        <StatCard
          label="MFA Session State"
          value={
            principal
              ? principal.mfa_verified
                ? 'VERIFIED'
                : principal.user.mfa_enabled
                  ? 'STEP_UP REQ'
                  : 'NOT ENROLLED'
              : null
          }
          hint="Validated per request by FastAPI"
          icon={KeyRound}
          tone={principal?.mfa_verified ? 'emerald' : 'amber'}
        />
        <StatCard
          label="Registered Devices"
          value={principal ? `${compliantCount}/${devices.length} compliant` : null}
          hint="Simulated posture from GET /api/v1/devices"
          icon={Laptop}
          tone="emerald"
        />
        <StatCard
          label="Session Expires (UTC)"
          value={
            currentSession
              ? new Date(currentSession.expires_at).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                })
              : null
          }
          hint={currentSession ? `Risk adjustment: ${currentSession.risk_adjustment}` : 'Server TTL'}
          icon={Timer}
          tone="slate"
        />
      </section>

      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <RiskScoreGauge
          score={latestDecision ? latestDecision.risk_score : null}
          factors={
            decisions.length > 0
              ? decisions.slice(0, 5).map((d) => ({
                  factor: `${d.resource_id}:${d.action}`,
                  score: d.risk_score,
                }))
              : []
          }
          title="Recent Evaluated Risk Scores"
        />

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <h2 className="text-sm font-semibold text-slate-100">
              Latest Authorization & Server Permissions
            </h2>
            {latestDecision ? <DecisionBadge outcome={latestDecision.outcome} /> : null}
          </div>

          {principal ? (
            <div className="mt-4 space-y-4">
              <div>
                <p className="text-xs font-medium text-slate-400">
                  Server-Loaded Permissions ({principal.permissions.length})
                </p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {principal.permissions.map((perm) => (
                    <span
                      key={perm.id}
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                    >
                      {perm.resource}:{perm.action}
                    </span>
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap gap-2 border-t border-slate-800 pt-3">
                <Link
                  to="/user/devices/register"
                  className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
                >
                  Register Device
                </Link>
                <Link
                  to="/mfa-verify"
                  className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/25"
                >
                  MFA Verification
                </Link>
                <Link
                  to="/user/resources"
                  className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  Protected Resources
                </Link>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
                >
                  Revoke & Logout
                </button>
              </div>
            </div>
          ) : (
            <div className="mt-4">
              <EmptyState
                title="Not signed in"
                description="Sign in at /login to load your server-side session, permissions, and risk telemetry."
                action={
                  <Link
                    to="/login"
                    className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                  >
                    Go to Login
                  </Link>
                }
              />
            </div>
          )}
        </div>
      </section>

      <DecisionDetailPanel decision={latestDecision} />
    </div>
  )
}
