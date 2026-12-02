import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider } from './context/AuthContext'
import { DashboardLayout } from './layouts/DashboardLayout'
import { PublicAuthLayout } from './layouts/PublicAuthLayout'
import { AccessDecisionLogsPage } from './pages/admin/AccessDecisionLogsPage'
import { AdminOverviewPage } from './pages/admin/AdminOverviewPage'
import { DeviceManagementPage } from './pages/admin/DeviceManagementPage'
import { PolicyManagementPage } from './pages/admin/PolicyManagementPage'
import { RiskMonitoringPage } from './pages/admin/RiskMonitoringPage'
import { SecurityAuditLogsPage } from './pages/admin/SecurityAuditLogsPage'
import { UserManagementPage } from './pages/admin/UserManagementPage'
import { LoginPage } from './pages/public/LoginPage'
import { MfaVerificationPage } from './pages/public/MfaVerificationPage'
import { RegisterPage } from './pages/public/RegisterPage'
import { AccessDecisionHistoryPage } from './pages/user/AccessDecisionHistoryPage'
import { DevicePostureStatusPage } from './pages/user/DevicePostureStatusPage'
import { DeviceRegistrationPage } from './pages/user/DeviceRegistrationPage'
import { ProtectedResourceAccessPage } from './pages/user/ProtectedResourceAccessPage'
import { UserOverviewPage } from './pages/user/UserOverviewPage'

function NotFoundPage() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-4 text-center text-slate-100">
      <p className="text-xs font-semibold uppercase tracking-widest text-cyan-400">404</p>
      <h1 className="mt-2 text-2xl font-bold">Route Not Found</h1>
      <p className="mt-1 text-sm text-slate-400">
        Select an entry point in the Zero Trust Security Console.
      </p>
      <div className="mt-6 flex flex-wrap justify-center gap-3">
        <Link
          to="/login"
          className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
        >
          Go to Login
        </Link>
        <Link
          to="/user/overview"
          className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
        >
          User Dashboard
        </Link>
        <Link
          to="/admin/overview"
          className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
        >
          Admin Dashboard
        </Link>
      </div>
    </div>
  )
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Navigate to="/login" replace />} />

          {/* PUBLIC AUTH PAGES (1 - 3) */}
          <Route element={<PublicAuthLayout />}>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/mfa-verify" element={<MfaVerificationPage />} />
          </Route>

          {/* USER & ADMIN DASHBOARD SHELL (4 - 15) */}
          <Route element={<DashboardLayout />}>
            <Route path="/user/overview" element={<UserOverviewPage />} />
            <Route path="/user/devices/register" element={<DeviceRegistrationPage />} />
            <Route path="/user/devices/posture" element={<DevicePostureStatusPage />} />
            <Route path="/user/resources" element={<ProtectedResourceAccessPage />} />
            <Route path="/user/decisions" element={<AccessDecisionHistoryPage />} />

            <Route path="/admin/overview" element={<AdminOverviewPage />} />
            <Route path="/admin/users" element={<UserManagementPage />} />
            <Route path="/admin/devices" element={<DeviceManagementPage />} />
            <Route path="/admin/policies" element={<PolicyManagementPage />} />
            <Route path="/admin/risk" element={<RiskMonitoringPage />} />
            <Route path="/admin/decisions" element={<AccessDecisionLogsPage />} />
            <Route path="/admin/audit-logs" element={<SecurityAuditLogsPage />} />
          </Route>

          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}

export default App
