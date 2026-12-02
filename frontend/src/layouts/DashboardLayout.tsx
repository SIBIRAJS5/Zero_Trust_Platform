import { useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { AlertCircle, Laptop, LogOut, Menu, Server, Shield, X } from 'lucide-react'
import { API_BASE_URL } from '../api/client'
import { BackendEnforcementBanner } from '../components/security/StatePanels'
import { useAuth } from '../context/AuthContext'
import {
  ADMIN_NAV_ITEMS,
  ALL_NAV_ITEMS,
  PUBLIC_NAV_ITEMS,
  USER_NAV_ITEMS,
  type NavItem,
} from '../navigation/navConfig'

function SidebarSection({
  title,
  items,
  onNavigate,
}: {
  title: string
  items: NavItem[]
  onNavigate?: () => void
}) {
  return (
    <div className="space-y-1">
      <p className="px-3 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
        {title}
      </p>
      <nav className="space-y-0.5" aria-label={title}>
        {items.map((item) => {
          const Icon = item.icon
          return (
            <NavLink
              key={item.id}
              to={item.path}
              onClick={onNavigate}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition ${
                  isActive
                    ? 'border border-cyan-500/30 bg-cyan-500/15 text-cyan-200'
                    : 'border border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="truncate">{item.label}</span>
            </NavLink>
          )
        })}
      </nav>
    </div>
  )
}

export function DashboardLayout() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const location = useLocation()
  const navigate = useNavigate()
  const {
    principal,
    devices,
    activeDeviceId,
    setActiveDeviceId,
    sessionNotice,
    clearSessionNotice,
    logout,
  } = useAuth()
  const activeItem = ALL_NAV_ITEMS.find((item) => item.path === location.pathname)

  async function handleLogout() {
    await logout()
    navigate('/login')
  }

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <p className="text-xs font-bold tracking-wide text-slate-100">ZTNA CONSOLE</p>
            <p className="text-[10px] text-slate-400">Continuous Verification</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          aria-label="Close navigation drawer"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
        <SidebarSection
          title="User Dashboard"
          items={USER_NAV_ITEMS}
          onNavigate={() => setMobileMenuOpen(false)}
        />
        <SidebarSection
          title="Admin Dashboard"
          items={ADMIN_NAV_ITEMS}
          onNavigate={() => setMobileMenuOpen(false)}
        />
        <SidebarSection
          title="Public Auth"
          items={PUBLIC_NAV_ITEMS}
          onNavigate={() => setMobileMenuOpen(false)}
        />
      </div>

      <div className="border-t border-slate-800 p-3">
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px]">
          <div className="flex items-center gap-1.5 font-medium text-slate-300">
            <Server className="h-3.5 w-3.5 text-cyan-400" />
            FastAPI Policy Authority
          </div>
          <p className="mt-1 truncate font-mono text-[10px] text-slate-500">{API_BASE_URL}</p>
        </div>
      </div>
    </div>
  )

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-64 shrink-0 border-r border-slate-800 bg-slate-900/60 lg:block">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {mobileMenuOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 w-72 border-r border-slate-800 bg-slate-900">
            {sidebarContent}
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex min-h-16 flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-950/90 px-4 py-2 backdrop-blur-md sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg border border-slate-800 bg-slate-900 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="truncate text-sm font-semibold text-slate-100 sm:text-base">
                {activeItem?.label ?? 'Zero Trust Security Dashboard'}
              </h1>
              <p className="hidden truncate text-xs text-slate-400 sm:block">
                {activeItem?.description ?? 'FastAPI PEP/PDP Continuous Verification'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {devices.length > 0 ? (
              <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-xs">
                <Laptop className="h-3.5 w-3.5 text-cyan-400" />
                <select
                  aria-label="Active Device Context (X-Device-ID)"
                  value={activeDeviceId ?? ''}
                  onChange={(e) => setActiveDeviceId(e.target.value || null)}
                  className="bg-transparent text-xs text-slate-200 focus:outline-none"
                >
                  <option value="" className="bg-slate-900">
                    No Device Header
                  </option>
                  {devices.map((d) => (
                    <option key={d.id} value={d.id} className="bg-slate-900">
                      {d.device_name} ({d.compliance_status})
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            {principal ? (
              <>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-200">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                  {principal.user.username} · {principal.role}
                  {principal.mfa_verified ? ' · MFA OK' : ''}
                </span>
                <button
                  type="button"
                  onClick={() => void handleLogout()}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-rose-500/40 hover:text-rose-200"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Logout
                </button>
              </>
            ) : (
              <NavLink
                to="/login"
                className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
              >
                Sign In
              </NavLink>
            )}
          </div>
        </header>

        <main className="flex-1 space-y-5 p-4 sm:p-6">
          {sessionNotice ? (
            <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-200">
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
          <BackendEnforcementBanner />
          <Outlet />
        </main>
      </div>
    </div>
  )
}
