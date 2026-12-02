import { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { AdminReauthPanel } from '../../components/security/AdminReauthModal'
import { ComplianceBadge } from '../../components/security/DecisionBadge'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
  SimulatedPostureBanner,
} from '../../components/security/StatePanels'
import type { ComplianceStatus, DeviceRead } from '../../types/zeroTrust'

export function DeviceManagementPage() {
  const [devices, setDevices] = useState<DeviceRead[]>([])
  const [loading, setLoading] = useState(true)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [reauthNeeded, setReauthNeeded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const loadDevices = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const list = await adminApi.listAllDevices()
      setDevices(list)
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
        void loadDevices()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadDevices])

  async function handlePostureChange(deviceId: string, compliance: ComplianceStatus) {
    setBusyId(deviceId)
    setError(null)
    setNotice(null)
    try {
      await adminApi.updateDevicePosture(deviceId, {
        compliance_status: compliance,
        reason: `Admin simulation updated to ${compliance}`,
      })
      setReauthNeeded(false)
      setNotice(`Simulated compliance updated to ${compliance} (audited by FastAPI).`)
      await loadDevices()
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
      <SimulatedPostureBanner />

      <AdminReauthPanel
        requiredNotice={reauthNeeded}
        onReauthenticated={() => {
          setReauthNeeded(false)
          setError(null)
        }}
      />

      {error ? (
        <ErrorState title="Device Management Error" message={error} onRetry={loadDevices} />
      ) : null}

      {notice ? (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          {notice}
        </div>
      ) : null}

      {loading ? (
        <LoadingState message="Loading global device inventory from /api/v1/admin/devices…" />
      ) : (
        <DataTableShell
          title="All Registered Devices (Simulated Compliance Controls)"
          subtitle="GET /api/v1/admin/devices · PATCH /api/v1/admin/devices/{device_id}/posture"
          columns={[
            'Device Name',
            'Owner ID',
            'Operating System',
            'Registration',
            'Simulated Compliance',
            'Last Assessed',
            'Set Simulated State',
          ]}
          toolbar={
            <button
              type="button"
              onClick={() => void loadDevices()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          }
          emptyTitle="No device inventory loaded"
          emptyDescription="Device compliance transitions execute exclusively via FastAPI with full posture history and audit trails."
        >
          {devices.length > 0
            ? devices.map((device) => (
                <tr key={device.id} className="hover:bg-slate-950/50">
                  <td className="px-4 py-3 font-medium text-slate-100">{device.device_name}</td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                    {device.owner_id.slice(0, 8)}…
                  </td>
                  <td className="px-4 py-3 text-slate-300">{device.operating_system}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {device.registration_status}
                  </td>
                  <td className="px-4 py-3">
                    <ComplianceBadge status={device.compliance_status} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">
                    {device.last_assessed_at
                      ? new Date(device.last_assessed_at).toLocaleString()
                      : 'Never'}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1.5">
                      {(['COMPLIANT', 'NON_COMPLIANT', 'UNKNOWN'] as const).map((status) => (
                        <button
                          key={status}
                          type="button"
                          disabled={busyId === device.id}
                          onClick={() => void handlePostureChange(device.id, status)}
                          className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-50"
                        >
                          {status}
                        </button>
                      ))}
                    </div>
                  </td>
                </tr>
              ))
            : null}
        </DataTableShell>
      )}
    </div>
  )
}
