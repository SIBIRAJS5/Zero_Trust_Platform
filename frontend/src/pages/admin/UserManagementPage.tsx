import { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { AdminReauthPanel } from '../../components/security/AdminReauthModal'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
} from '../../components/security/StatePanels'
import type { RoleName, UserRead } from '../../types/zeroTrust'

export function UserManagementPage() {
  const [users, setUsers] = useState<UserRead[]>([])
  const [loading, setLoading] = useState(true)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [reauthNeeded, setReauthNeeded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [actionNotice, setActionNotice] = useState<string | null>(null)

  const loadUsers = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await adminApi.listUsers()
      setUsers(data)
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
        void loadUsers()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadUsers])

  async function runMutation(userId: string, label: string, fn: () => Promise<void>) {
    setBusyId(userId)
    setError(null)
    setActionNotice(null)
    try {
      await fn()
      setReauthNeeded(false)
      setActionNotice(label)
      await loadUsers()
    } catch (err) {
      const normalized = normalizeApiError(err)
      if (normalized.errorCode === 'REAUTHENTICATION_REQUIRED') {
        setReauthNeeded(true)
      }
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setBusyId(null)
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
        <ErrorState title="User Management Request Rejected" message={error} onRetry={loadUsers} />
      ) : null}

      {actionNotice ? (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          {actionNotice}
        </div>
      ) : null}

      {loading ? (
        <LoadingState message="Loading registered users from /api/v1/admin/users…" />
      ) : (
        <DataTableShell
          title="Registered Users Directory"
          subtitle="GET /api/v1/admin/users · PATCH /role · POST /disable · POST /revoke-sessions"
          columns={[
            'Username',
            'Email',
            'Database Role',
            'MFA Enabled',
            'Account Status',
            'Role Assignment',
            'Account Operations',
          ]}
          toolbar={
            <button
              type="button"
              onClick={() => void loadUsers()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          }
          emptyTitle="No user records retrieved"
          emptyDescription="Only verified FastAPI ADMIN principals can enumerate or manage user accounts."
        >
          {users.length > 0
            ? users.map((u) => {
                const roleName = (u.role?.name ?? 'STUDENT') as RoleName
                const isBusy = busyId === u.id
                return (
                  <tr key={u.id} className="hover:bg-slate-950/50">
                    <td className="px-4 py-3 font-medium text-slate-100">{u.username}</td>
                    <td className="px-4 py-3 text-slate-400">{u.email}</td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{roleName}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {u.mfa_enabled ? 'Enabled' : 'Disabled'}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                          u.is_active
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-rose-500/15 text-rose-300'
                        }`}
                      >
                        {u.account_status}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <select
                        aria-label={`Change role for ${u.username}`}
                        disabled={isBusy}
                        value={roleName}
                        onChange={(e) => {
                          const nextRole = e.target.value as RoleName
                          void runMutation(u.id, `Updated ${u.username} role to ${nextRole}.`, () =>
                            adminApi.updateUserRole(
                              u.id,
                              nextRole,
                              'Admin UI role reassignment',
                            ),
                          )
                        }}
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                      >
                        <option value="STUDENT">STUDENT</option>
                        <option value="RESEARCHER">RESEARCHER</option>
                        <option value="ADMIN">ADMIN</option>
                      </select>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1.5">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            void runMutation(
                              u.id,
                              `Revoked active sessions for ${u.username}.`,
                              () => adminApi.revokeAllUserSessions(u.id),
                            )
                          }
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-200 hover:bg-amber-500/20 disabled:opacity-50"
                        >
                          Revoke Sessions
                        </button>
                        {u.is_active ? (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() =>
                              void runMutation(u.id, `Disabled account ${u.username}.`, () =>
                                adminApi.disableUser(u.id),
                              )
                            }
                            className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
                          >
                            Disable
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() =>
                              void runMutation(u.id, `Re-enabled account ${u.username}.`, () =>
                                adminApi.enableUser(u.id),
                              )
                            }
                            className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
                          >
                            Enable
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })
            : null}
        </DataTableShell>
      )}
    </div>
  )
}
