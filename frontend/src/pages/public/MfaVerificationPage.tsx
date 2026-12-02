import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { CheckCircle2, KeyRound, QrCode } from 'lucide-react'
import { authApi } from '../../api/authApi'
import { normalizeApiError } from '../../api/client'
import { DecisionBadge } from '../../components/security/DecisionBadge'
import { ErrorState, LoadingState } from '../../components/security/StatePanels'
import { useAuth } from '../../context/AuthContext'
import type { MfaEnrollResponse, MfaStatusResponse } from '../../types/zeroTrust'

export function MfaVerificationPage() {
  const { refreshSession } = useAuth()
  const [mfaStatus, setMfaStatus] = useState<MfaStatusResponse | null>(null)
  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null)
  const [otpCode, setOtpCode] = useState('')
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [successMsg, setSuccessMsg] = useState<string | null>(null)

  const loadMfaStatus = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const status = await authApi.getMfaStatus()
      setMfaStatus(status)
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
        void loadMfaStatus()
      }
    })
    return () => {
      cancelled = true
    }
  }, [loadMfaStatus])

  async function handleStartEnroll() {
    setSubmitting(true)
    setError(null)
    setSuccessMsg(null)
    try {
      const data = await authApi.enrollMfa()
      setEnrollment(data)
      await loadMfaStatus()
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setSubmitting(false)
    }
  }

  async function handleVerifyOrEnable(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    setSuccessMsg(null)
    try {
      const resp = mfaStatus?.mfa_enabled
        ? await authApi.verifyMfa(otpCode.trim())
        : await authApi.enableMfa(otpCode.trim())
      setOtpCode('')
      setEnrollment(null)
      setSuccessMsg(resp.message)
      await refreshSession()
      await loadMfaStatus()
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl sm:p-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/15 p-2.5 text-amber-300">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-slate-100">TOTP MFA Verification</h1>
            <p className="text-xs text-slate-400">
              POST /api/v1/auth/mfa/enroll · /enable · /verify (PyOTP replay-protected)
            </p>
          </div>
        </div>
        {mfaStatus?.session_mfa_verified ? (
          <DecisionBadge outcome="ALLOW" />
        ) : (
          <DecisionBadge outcome="STEP_UP" />
        )}
      </div>

      {loading ? (
        <div className="mt-5">
          <LoadingState message="Loading MFA status from FastAPI…" />
        </div>
      ) : null}

      {error ? (
        <div className="mt-4">
          <ErrorState title="MFA Operation Error" message={error} onRetry={loadMfaStatus} />
        </div>
      ) : null}

      {successMsg ? (
        <div className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-950/30 p-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <span>{successMsg}</span>
        </div>
      ) : null}

      {!loading && mfaStatus ? (
        <>
          <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-300">
                Enrollment:{' '}
                <strong className="text-slate-100">
                  {mfaStatus.mfa_enabled ? 'ENABLED' : 'NOT ENABLED'}
                </strong>
              </span>
              <span className="text-slate-300">
                Current Session:{' '}
                <strong
                  className={
                    mfaStatus.session_mfa_verified ? 'text-emerald-300' : 'text-amber-300'
                  }
                >
                  {mfaStatus.session_mfa_verified ? 'MFA VERIFIED' : 'UNVERIFIED'}
                </strong>
              </span>
            </div>
            {!mfaStatus.mfa_enabled ? (
              <button
                type="button"
                disabled={submitting}
                onClick={handleStartEnroll}
                className="mt-3 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-60"
              >
                {enrollment ? 'Regenerate Enrollment QR' : 'Generate Authenticator QR'}
              </button>
            ) : null}
          </div>

          {enrollment ? (
            <div className="mt-5 flex flex-col items-center rounded-xl border border-slate-700 bg-slate-950 p-5 text-center">
              <img
                src={enrollment.qr_code_data_uri}
                alt="TOTP Enrollment QR Code"
                className="h-44 w-44 rounded-lg bg-white p-2"
              />
              <p className="mt-3 text-xs font-medium text-slate-200">
                Scan with Google Authenticator / 1Password ({enrollment.issuer})
              </p>
              <p className="mt-1 break-all font-mono text-[11px] text-cyan-300">
                Secret: {enrollment.secret}
              </p>
            </div>
          ) : !mfaStatus.mfa_enabled ? (
            <div className="mt-5 flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/70 p-5 text-center">
              <QrCode className="h-10 w-10 text-slate-500" />
              <p className="mt-2 text-xs font-medium text-slate-300">
                Click “Generate Authenticator QR” to enroll TOTP MFA
              </p>
            </div>
          ) : null}

          <form className="mt-5 space-y-4" onSubmit={handleVerifyOrEnable}>
            <div>
              <label htmlFor="mfa-otp" className="block text-xs font-medium text-slate-300">
                6-Digit TOTP Verification Code
              </label>
              <input
                id="mfa-otp"
                type="text"
                required
                inputMode="numeric"
                maxLength={6}
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value)}
                placeholder="000000"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-center font-mono text-lg tracking-[0.4em] text-slate-100 placeholder:text-slate-600 focus:border-amber-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-amber-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-amber-500 disabled:opacity-60"
            >
              {submitting
                ? 'Verifying OTP…'
                : mfaStatus.mfa_enabled
                  ? 'Verify TOTP Session'
                  : 'Confirm & Enable MFA'}
            </button>
          </form>
        </>
      ) : null}

      <div className="mt-6 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
        <Link to="/login" className="font-medium text-slate-300 hover:underline">
          ← Back to Login
        </Link>
        <Link to="/user/overview" className="font-medium text-cyan-300 hover:underline">
          User Dashboard →
        </Link>
      </div>
    </section>
  )
}
