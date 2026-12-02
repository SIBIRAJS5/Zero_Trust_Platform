import { useState, type FormEvent } from 'react'
import { KeyRound, ShieldCheck } from 'lucide-react'
import { adminApi } from '../../api/adminApi'
import { normalizeApiError } from '../../api/client'
import { useAuth } from '../../context/AuthContext'

export function AdminReauthPanel({
  onReauthenticated,
  requiredNotice = false,
}: {
  onReauthenticated?: () => void
  requiredNotice?: boolean
}) {
  const { principal, refreshSession } = useAuth()
  const [password, setPassword] = useState('')
  const [otpCode, setOtpCode] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [success, setSuccess] = useState<string | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    setSuccess(null)
    try {
      await adminApi.reauthenticate({
        password,
        otp_code: otpCode.trim() ? otpCode.trim() : undefined,
      })
      await refreshSession()
      setPassword('')
      setOtpCode('')
      setSuccess('Step-up administrator reauthentication verified.')
      onReauthenticated?.()
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      className={`rounded-xl border p-4 ${
        requiredNotice
          ? 'border-amber-500/50 bg-amber-950/30'
          : 'border-slate-800 bg-slate-900/70'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/15 p-2 text-amber-300">
            <KeyRound className="h-4 w-4" />
          </div>
          <div>
            <p className="text-xs font-semibold text-slate-100">
              {requiredNotice
                ? 'Fresh Administrator Reauthentication Required (HTTP 403)'
                : 'Step-Up Administrator Reauthentication'}
            </p>
            <p className="text-[11px] text-slate-400">
              POST /api/v1/admin/reauthenticate · Validated by FastAPI (300s freshness window)
            </p>
          </div>
        </div>
        {principal?.mfa_verified ? (
          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
            <ShieldCheck className="h-3 w-3" />
            MFA Verified Session
          </span>
        ) : null}
      </div>

      <form onSubmit={handleSubmit} className="mt-3 flex flex-wrap items-end gap-3">
        <div className="min-w-44 flex-1">
          <label htmlFor="admin-reauth-pw" className="block text-[11px] text-slate-300">
            Confirm Admin Password
          </label>
          <input
            id="admin-reauth-pw"
            type="password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Current password"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-amber-500 focus:outline-none"
          />
        </div>

        <div className="w-36">
          <label htmlFor="admin-reauth-otp" className="block text-[11px] text-slate-300">
            TOTP Code {principal?.user.mfa_enabled ? '(required)' : '(if MFA on)'}
          </label>
          <input
            id="admin-reauth-otp"
            type="text"
            inputMode="numeric"
            maxLength={6}
            value={otpCode}
            onChange={(e) => setOtpCode(e.target.value)}
            placeholder="123456"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-amber-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="rounded-lg bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-60"
        >
          {submitting ? 'Verifying…' : 'Verify Reauth'}
        </button>
      </form>

      {error ? <p className="mt-2 text-xs text-rose-300">{error}</p> : null}
      {success ? <p className="mt-2 text-xs text-emerald-300">{success}</p> : null}
    </div>
  )
}

