import { useCallback, useEffect, useState } from 'react'
import { MonitorCheck, RefreshCw } from 'lucide-react'
import { normalizeApiError } from '../../api/client'
import { devicesApi } from '../../api/devicesApi'
import { ComplianceBadge } from '../../components/security/DecisionBadge'
import {
  DataTableShell,
  ErrorState,
  LoadingState,
  SimulatedPostureBanner,
} from '../../components/security/StatePanels'
import { StatCard } from '../../components/security/StatCard'
import { useAuth } from '../../context/AuthContext'
import type { DevicePostureHistoryRead, DeviceRead } from '../../types/zeroTrust'

export function DevicePostureStatusPage() {
  const { activeDeviceId, setActiveDeviceId } = useAuth()
  const [devices, setDevices] = useState<DeviceRead[]>([])
  const [history, setHistory] = useState<DevicePostureHistoryRead[]>([])
  const [selectedHistoryDevice, setSelectedHistoryDevice] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadDevices = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const list = await devicesApi.listMyDevices()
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

  async function handleInspectHistory(deviceId: string) {
    try {
      const rows = await devicesApi.getDeviceHistory(deviceId)
      setSelectedHistoryDevice(deviceId)
      setHistory(rows)
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    }
  }

  async function handleUnregister(deviceId: string) {
    try {
      await devicesApi.unregisterDevice(deviceId)
      await loadDevices()
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    }
  }

  const activeDevice = devices.find((d) => d.id === activeDeviceId) ?? devices[0] ?? null

  return (
    <div className="space-y-6">
      <SimulatedPostureBanner />

      {error ? (
        <ErrorState title="Device Posture Load Failed" message={error} onRetry={loadDevices} />
      ) : null}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Active Device Compliance"
          value={activeDevice ? `${activeDevice.compliance_status} (Sim)` : null}
          hint={activeDevice ? activeDevice.device_name : 'No active device selected'}
          icon={MonitorCheck}
          tone="cyan"
        />
        <StatCard
          label="Freshness Threshold"
          value="15 min"
          hint="Configured server-side assessment max age"
          icon={RefreshCw}
          tone="amber"
        />
        <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Simulated Posture Legend
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            <ComplianceBadge status="COMPLIANT" />
            <ComplianceBadge status="NON_COMPLIANT" />
            <ComplianceBadge status="UNKNOWN" />
          </div>
        </div>
      </section>

      {loading ? (
        <LoadingState message="Fetching registered devices from FastAPI…" />
      ) : (
        <DataTableShell
          title="My Registered Devices (Simulated Posture Status)"
          subtitle="GET /api/v1/devices · Re-evaluated by the PEP on every protected API request"
          columns={[
            'Device Name',
            'Operating System',
            'Registration Status',
            'Simulated Compliance',
            'Last Assessment',
            'Actions',
          ]}
          toolbar={
            <button
              type="button"
              onClick={() => void loadDevices()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh Posture
            </button>
          }
          emptyTitle="No registered devices found"
          emptyDescription="Register a device at /user/devices/register so requests include a trusted X-Device-ID."
        >
          {devices.length > 0
            ? devices.map((device) => {
                const isSelected = device.id === activeDeviceId
                return (
                  <tr key={device.id} className="hover:bg-slate-950/50">
                    <td className="px-4 py-3 font-medium text-slate-100">
                      {device.device_name}
                      {isSelected ? (
                        <span className="ml-2 rounded bg-cyan-500/20 px-1.5 py-0.5 text-[10px] text-cyan-300">
                          ACTIVE
                        </span>
                      ) : null}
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
                        <button
                          type="button"
                          onClick={() => setActiveDeviceId(device.id)}
                          className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/25"
                        >
                          Use Header
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleInspectHistory(device.id)}
                          className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
                        >
                          History
                        </button>
                        {device.registration_status === 'REGISTERED' ? (
                          <button
                            type="button"
                            onClick={() => void handleUnregister(device.id)}
                            className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20"
                          >
                            Unregister
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                )
              })
            : null}
        </DataTableShell>
      )}

      {selectedHistoryDevice ? (
        <DataTableShell
          title={`Posture Transition History (${selectedHistoryDevice})`}
          columns={['Assessed At', 'Previous → New Registration', 'Previous → New Compliance', 'Reason']}
          emptyTitle="No posture history records"
          emptyDescription="Transitions are recorded whenever device state changes."
        >
          {history.length > 0
            ? history.map((item) => (
                <tr key={item.id}>
                  <td className="px-4 py-2.5 font-mono text-slate-400">
                    {new Date(item.assessed_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {item.previous_registration_status ?? 'NONE'} → {item.new_registration_status}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {item.previous_compliance_status ?? 'NONE'} → {item.new_compliance_status}
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">{item.reason ?? '—'}</td>
                </tr>
              ))
            : null}
        </DataTableShell>
      ) : null}
    </div>
  )
}
