import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { LockKeyhole, ShieldCheck } from 'lucide-react'
import { authApi } from '../../api/authApi'
import { normalizeApiError } from '../../api/client'
import { ErrorState } from '../../components/security/StatePanels'
import { useAuth } from '../../context/AuthContext'

export function LoginPage() {
  const navigate = useNavigate()
  const { refreshSession, clearSessionNotice } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    clearSessionNotice()
    try {
      const loginResp = await authApi.login({ username, password })
      const me = await refreshSession()
      const roleName = me?.role ?? loginResp.user.role?.name
      if (roleName === 'ADMIN') {
        navigate('/admin/overview')
      } else {
        navigate('/user/overview')
      }
    } catch (err) {
      const normalized = normalizeApiError(err)
      setError(`${normalized.errorCode}: ${normalized.message}`)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl sm:p-8">
      <div className="flex items-center gap-3">
        <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/15 p-2.5 text-cyan-300">
          <LockKeyhole className="h-5 w-5" />
        </div>
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Sign In to Zero Trust Console</h1>
          <p className="text-xs text-slate-400">
            POST /api/v1/auth/login · Sets HttpOnly SameSite cookie & revocable session
          </p>
        </div>
      </div>

      {error ? (
        <div className="mt-4">
          <ErrorState title="Authentication Failed" message={error} />
        </div>
      ) : null}

      <form className="mt-6 space-y-4" onSubmit={handleSubmit}>
        <div>
          <label htmlFor="login-username" className="block text-xs font-medium text-slate-300">
            Username
          </label>
          <input
            id="login-username"
            type="text"
            required
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="e.g. researcher_alex"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
            Password
          </label>
          <input
            id="login-password"
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••••••"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-60"
        >
          <ShieldCheck className="h-4 w-4" />
          {submitting ? 'Authenticating…' : 'Sign In'}
        </button>
      </form>

      <div className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-4 text-xs text-slate-400">
        <span>
          New account?{' '}
          <Link to="/register" className="font-medium text-cyan-300 hover:underline">
            Register identity
          </Link>
        </span>
        <Link to="/mfa-verify" className="font-medium text-amber-300 hover:underline">
          Verify TOTP MFA →
        </Link>
      </div>
    </section>
  )
}
