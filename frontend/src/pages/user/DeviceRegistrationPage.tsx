import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { CheckCircle2, PlusSquare } from 'lucide-react'
import { normalizeApiError } from '../../api/client'
import { devicesApi } from '../../api/devicesApi'
import { ComplianceBadge } from '../../components/security/DecisionBadge'
import { ErrorState, SimulatedPostureBanner } from '../../components/security/StatePanels'
import { useAuth } from '../../context/AuthContext'
import type { DeviceRead } from '../../types/zeroTrust'

export function DeviceRegistrationPage() {
  const { setActiveDeviceId, refreshDevices } = useAuth()
  const [deviceName, setDeviceName] = useState('')
  const [operatingSystem, setOperatingSystem] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [createdDevice, setCreatedDevice] = useState<DeviceRead | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    setCreatedDevice(null)
    try {
      const device = await devicesApi.registerDevice({
        device_name: deviceName,
        operating_system: operatingSystem,
      })
      setCreatedDevice(device)
      setActiveDeviceId(device.id)
      await refreshDevices()
      setDeviceName('')
      setOperatingSystem('')
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-6">
      <SimulatedPostureBanner />

      <section className="max-w-2xl rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-3 border-b border-slate-800 pb-4">
          <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/15 p-2 text-cyan-300">
            <PlusSquare className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">Register Endpoint Device</h2>
            <p className="text-xs text-slate-400">
              POST /api/v1/devices/register · Compliance initializes to UNKNOWN (simulated)
            </p>
          </div>
        </div>

        {error ? (
          <div className="mt-4">
            <ErrorState title="Device Registration Failed" message={error} />
          </div>
        ) : null}

        {createdDevice ? (
          <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-950/30 p-4 text-xs text-emerald-200">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                Registered: {createdDevice.device_name}
              </div>
              <ComplianceBadge status={createdDevice.compliance_status} />
            </div>
            <p className="mt-1 font-mono text-[11px] text-emerald-300/90">
              Device ID: {createdDevice.id} (automatically selected as active X-Device-ID)
            </p>
            <Link
              to="/user/devices/posture"
              className="mt-2 inline-block font-semibold text-cyan-300 hover:underline"
            >
              View Device Posture Status →
            </Link>
          </div>
        ) : null}

        <form className="mt-5 space-y-4" onSubmit={handleSubmit}>
          <div>
            <label htmlFor="device-name" className="block text-xs font-medium text-slate-300">
              Device Name
            </label>
            <input
              id="device-name"
              type="text"
              required
              minLength={2}
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="e.g. lab-macbook-pro-01"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="device-os" className="block text-xs font-medium text-slate-300">
              Operating System
            </label>
            <input
              id="device-os"
              type="text"
              required
              minLength={2}
              value={operatingSystem}
              onChange={(e) => setOperatingSystem(e.target.value)}
              placeholder="e.g. macOS 15.2 / Ubuntu 24.04"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-400">
            Client-submitted compliance flags are never accepted. FastAPI initializes simulated
            compliance as <span className="font-mono text-amber-300">UNKNOWN</span> until an
            authorized administrator verifies device posture.
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-60"
          >
            {submitting ? 'Registering…' : 'Register Device'}
          </button>
        </form>
      </section>
    </div>
  )
}
