import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Plus, RefreshCw } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { AdminReauthPanel } from '../../components/security/AdminReauthModal'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
} from '../../components/security/StatePanels'
import type { PolicyAuditLogRead, PolicyRead } from '../../types/zeroTrust'

export function PolicyManagementPage() {
  const [policies, setPolicies] = useState<PolicyRead[]>([])
  const [auditLogs, setAuditLogs] = useState<PolicyAuditLogRead[]>([])
  const [loading, setLoading] = useState(true)
  const [reauthNeeded, setReauthNeeded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [showCreate, setShowCreate] = useState(false)

  // New policy form fields
  const [policyId, setPolicyId] = useState('')
  const [policyName, setPolicyName] = useState('')
  const [description, setDescription] = useState('')
  const [resource, setResource] = useState('lab-notes')
  const [actionName, setActionName] = useState('read')
  const [roleName, setRoleName] = useState('RESEARCHER')
  const [requireMfa, setRequireMfa] = useState(false)

  const loadPolicies = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [polList, logList] = await Promise.all([
        adminApi.listPolicies(true),
        adminApi.listPolicyAuditLogs(),
      ])
      setPolicies(polList)
      setAuditLogs(logList)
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
        void loadPolicies()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadPolicies])

  async function handleToggle(pol: PolicyRead) {
    setError(null)
    try {
      if (pol.is_enabled) {
        await adminApi.deactivatePolicy(pol.policy_id)
      } else {
        await adminApi.activatePolicy(pol.policy_id)
      }
      setReauthNeeded(false)
      await loadPolicies()
    } catch (err) {
      const normalized = normalizeApiError(err)
      if (normalized.errorCode === 'REAUTHENTICATION_REQUIRED') {
        setReauthNeeded(true)
      }
      setError(`${normalized.errorCode}: ${normalized.message}`)
    }
  }

  async function handleCreatePolicy(event: FormEvent) {
    event.preventDefault()
    setError(null)
    try {
      await adminApi.createPolicy({
        policy_id: policyId.trim().toUpperCase(),
        policy_name: policyName.trim(),
        description: description.trim(),
        resource,
        allowed_actions: [actionName],
        subject_conditions: { roles: [roleName], attributes: {} },
        device_conditions: { require_registered: true, require_compliant: true },
        context_conditions: {
          allowed_network_zones: ['campus_lan'],
          step_up_network_zones: [],
          allowed_utc_hours: [0, 24],
        },
        risk_threshold: 40,
        deny_risk_threshold: 70,
        require_mfa: requireMfa,
        decision: 'PERMIT',
        priority: 150,
        is_enabled: true,
      })
      setShowCreate(false)
      setPolicyId('')
      setPolicyName('')
      setDescription('')
      setReauthNeeded(false)
      await loadPolicies()
    } catch (err) {
      const normalized = normalizeApiError(err)
      if (normalized.errorCode === 'REAUTHENTICATION_REQUIRED') {
        setReauthNeeded(true)
      }
      setError(`${normalized.errorCode}: ${normalized.message}`)
    }
  }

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
        <ErrorState title="Policy Management Rejection" message={error} onRetry={loadPolicies} />
      ) : null}

      {showCreate ? (
        <form
          onSubmit={handleCreatePolicy}
          className="grid grid-cols-1 gap-4 rounded-xl border border-slate-700 bg-slate-900/90 p-5 sm:grid-cols-2"
        >
          <div>
            <label className="block text-xs text-slate-300">Policy ID (UPPERCASE)</label>
            <input
              type="text"
              required
              value={policyId}
              onChange={(e) => setPolicyId(e.target.value)}
              placeholder="POL-CUSTOM-LAB-READ"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300">Policy Name</label>
            <input
              type="text"
              required
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              placeholder="Custom Lab Read Access"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="block text-xs text-slate-300">Description</label>
            <input
              type="text"
              required
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Policy rationale recorded in audit log"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300">Resource</label>
            <select
              value={resource}
              onChange={(e) => setResource(e.target.value)}
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="lab-notes">lab-notes</option>
              <option value="research-documents">research-documents</option>
              <option value="research-datasets">research-datasets</option>
              <option value="admin-reports">admin-reports</option>
              <option value="user-management">user-management</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-300">Action & Allowed Role</label>
            <div className="mt-1 flex gap-2">
              <input
                type="text"
                required
                value={actionName}
                onChange={(e) => setActionName(e.target.value)}
                className="w-1/2 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
              />
              <select
                value={roleName}
                onChange={(e) => setRoleName(e.target.value)}
                className="w-1/2 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
              >
                <option value="STUDENT">STUDENT</option>
                <option value="RESEARCHER">RESEARCHER</option>
                <option value="ADMIN">ADMIN</option>
              </select>
            </div>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={requireMfa}
              onChange={(e) => setRequireMfa(e.target.checked)}
            />
            Require TOTP MFA Verification
          </label>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              Save Policy
            </button>
          </div>
        </form>
      ) : null}

      {loading ? (
        <LoadingState message="Loading database policies from /api/v1/admin/policies…" />
      ) : (
        <DataTableShell
          title="Zero Trust Access Policy Catalogue"
          subtitle="GET / POST / PATCH / activate / deactivate via /api/v1/admin/policies"
          columns={[
            'Policy ID',
            'Resource',
            'Actions',
            'Allowed Roles',
            'MFA',
            'Risk Window',
            'Priority',
            'Outcome',
            'Controls',
          ]}
          toolbar={
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void loadPolicies()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
              <button
                type="button"
                onClick={() => setShowCreate((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                <Plus className="h-3.5 w-3.5" />
                Create Policy
              </button>
            </div>
          }
          emptyTitle="No policies retrieved from database"
          emptyDescription="Only authenticated ADMIN principals can inspect and govern access policies."
        >
          {policies.length > 0
            ? policies.map((pol) => (
                <tr key={pol.policy_id} className="hover:bg-slate-950/50">
                  <td className="px-4 py-3 font-mono font-semibold text-cyan-300">
                    {pol.policy_id}
                  </td>
                  <td className="px-4 py-3 text-slate-200">{pol.resource}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {pol.allowed_actions.join(', ')}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {pol.subject_conditions.roles.join(', ')}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{pol.require_mfa ? 'Yes' : 'No'}</td>
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">
                    {pol.risk_threshold} / {pol.deny_risk_threshold}
                  </td>
                  <td className="px-4 py-3 tabular-nums text-slate-300">{pol.priority}</td>
                  <td className="px-4 py-3">
                    <DecisionBadge outcome={pol.decision} />
                  </td>
                  <td className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => void handleToggle(pol)}
                      className={`rounded border px-2.5 py-1 text-[11px] font-medium ${
                        pol.is_enabled
                          ? 'border-rose-500/30 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20'
                          : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20'
                      }`}
                    >
                      {pol.is_enabled ? 'Deactivate' : 'Activate'}
                    </button>
                  </td>
                </tr>
              ))
            : null}
        </DataTableShell>
      )}

      {auditLogs.length > 0 ? (
        <DataTableShell
          title="Policy Change Audit Trail"
          columns={['Changed At', 'Policy ID', 'Change Type', 'Outcome', 'Reason Code']}
          emptyTitle="No policy modifications logged"
          emptyDescription="Every policy creation and update records an immutable PolicyAuditLog."
        >
          {auditLogs.slice(0, 10).map((entry) => (
            <tr key={entry.id}>
              <td className="px-4 py-2.5 font-mono text-slate-400">
                {new Date(entry.changed_at).toLocaleString()}
              </td>
              <td className="px-4 py-2.5 font-mono text-cyan-300">{entry.policy_id}</td>
              <td className="px-4 py-2.5 font-mono text-slate-200">{entry.change_type}</td>
              <td className="px-4 py-2.5 font-mono text-slate-300">{entry.outcome}</td>
              <td className="px-4 py-2.5 font-mono text-slate-400">{entry.reason_code}</td>
            </tr>
          ))}
        </DataTableShell>
      ) : null}
    </div>
  )
}
