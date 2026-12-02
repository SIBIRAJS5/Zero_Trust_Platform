import { NavLink, Outlet } from 'react-router-dom'
import { AlertCircle, Shield } from 'lucide-react'
import { BackendEnforcementBanner } from '../components/security/StatePanels'
import { useAuth } from '../context/AuthContext'
import { PUBLIC_NAV_ITEMS } from '../navigation/navConfig'

export function PublicAuthLayout() {
  const { principal, sessionNotice, clearSessionNotice } = useAuth()

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <p className="text-xs font-bold tracking-wide text-slate-100">
                ZERO TRUST NETWORK ACCESS
              </p>
              <p className="text-[10px] text-slate-400">University Security Research Console</p>
            </div>
          </div>

          <nav
            className="flex flex-wrap items-center gap-1.5"
            aria-label="Public authentication navigation"
          >
            {PUBLIC_NAV_ITEMS.map((item) => (
              <NavLink
                key={item.id}
                to={item.path}
                className={({ isActive }) =>
                  `rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    isActive
                      ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                      : 'text-slate-300 hover:bg-slate-900 hover:text-slate-100'
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
            <span className="mx-1 h-4 w-px bg-slate-800" />
            <NavLink
              to="/user/overview"
              className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-700 hover:text-slate-100"
            >
              User Dashboard
            </NavLink>
            <NavLink
              to="/admin/overview"
              className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-700 hover:text-slate-100"
            >
              Admin Dashboard
            </NavLink>
            {principal ? (
              <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-300">
                {principal.user.username}
              </span>
            ) : null}
          </nav>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col justify-center gap-6 px-4 py-8 sm:px-6">
        <BackendEnforcementBanner context="Session authentication uses HttpOnly SameSite cookies with CSRF token verification." />
        {sessionNotice ? (
          <div className="mx-auto flex w-full max-w-lg items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-200">
            <div className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0 text-amber-400" />
              <span>{sessionNotice}</span>
            </div>
            <button
              type="button"
              onClick={clearSessionNotice}
              className="text-xs font-semibold text-amber-300 hover:underline"
            >
              Dismiss
            </button>
          </div>
        ) : null}
        <div className="mx-auto w-full max-w-lg">
          <Outlet />
        </div>
      </main>
    </div>
  )
}
