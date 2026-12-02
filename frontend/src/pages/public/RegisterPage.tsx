import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { CheckCircle2, ShieldAlert, UserPlus } from 'lucide-react'
import { authApi } from '../../api/authApi'
import { normalizeApiError } from '../../api/client'
import { ErrorState } from '../../components/security/StatePanels'
import type { UserRead } from '../../types/zeroTrust'

export function RegisterPage() {
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [createdUser, setCreatedUser] = useState<UserRead | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    setCreatedUser(null)
    try {
      const user = await authApi.register({ username, email, password })
      setCreatedUser(user)
      setPassword('')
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
          <UserPlus className="h-5 w-5" />
        </div>
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Register User Identity</h1>
          <p className="text-xs text-slate-400">
            POST /api/v1/auth/register · Server enforces default least-privilege STUDENT role
          </p>
        </div>
      </div>

      <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-400">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <span>
          Roles cannot be selected from the frontend. FastAPI assigns initial least-privilege
          permissions server-side.
        </span>
      </div>

      {error ? (
        <div className="mt-4">
          <ErrorState title="Registration Rejected" message={error} />
        </div>
      ) : null}

      {createdUser ? (
        <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-950/30 p-4 text-xs text-emerald-200">
          <div className="flex items-center gap-2 font-semibold">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            Account Created ({createdUser.username})
          </div>
          <p className="mt-1 text-emerald-300/90">
            Server assigned role:{' '}
            <span className="font-mono font-semibold">
              {createdUser.role?.name ?? 'STUDENT'}
            </span>
          </p>
          <Link
            to="/login"
            className="mt-3 inline-block rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
          >
            Proceed to Sign In →
          </Link>
        </div>
      ) : null}

      <form className="mt-5 space-y-4" onSubmit={handleSubmit}>
        <div>
          <label htmlFor="reg-username" className="block text-xs font-medium text-slate-300">
            Username
          </label>
          <input
            id="reg-username"
            type="text"
            required
            minLength={3}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="e.g. student_maya"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="reg-email" className="block text-xs font-medium text-slate-300">
            Institutional Email
          </label>
          <input
            id="reg-email"
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="name@university.edu"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="reg-password" className="block text-xs font-medium text-slate-300">
            Password (minimum 12 characters)
          </label>
          <input
            id="reg-password"
            type="password"
            required
            minLength={12}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••••••"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-lg bg-cyan-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-60"
        >
          {submitting ? 'Registering…' : 'Create Account'}
        </button>
      </form>

      <div className="mt-6 border-t border-slate-800 pt-4 text-xs text-slate-400">
        Already registered?{' '}
        <Link to="/login" className="font-medium text-cyan-300 hover:underline">
          Return to Login
        </Link>
      </div>
    </section>
  )
}
