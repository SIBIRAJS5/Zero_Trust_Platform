import type { LucideIcon } from 'lucide-react'
import {
  Activity,
  FileCheck2,
  FileLock2,
  History,
  KeyRound,
  Laptop,
  LayoutDashboard,
  LockKeyhole,
  MonitorCheck,
  PlusSquare,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  UserPlus,
  Users,
} from 'lucide-react'

export type NavSectionKey = 'public' | 'user' | 'admin'

export interface NavItem {
  id: string
  label: string
  path: string
  section: NavSectionKey
  icon: LucideIcon
  description: string
}

export const PUBLIC_NAV_ITEMS: NavItem[] = [
  {
    id: 'login',
    label: 'Login',
    path: '/login',
    section: 'public',
    icon: LockKeyhole,
    description: 'Authenticate via FastAPI session and short-lived JWT issuer.',
  },
  {
    id: 'register',
    label: 'User Registration',
    path: '/register',
    section: 'public',
    icon: UserPlus,
    description: 'Create an account provisioned with least-privilege default role.',
  },
  {
    id: 'mfa-verify',
    label: 'MFA Verification',
    path: '/mfa-verify',
    section: 'public',
    icon: KeyRound,
    description: 'TOTP multi-factor verification & authenticator enrollment shell.',
  },
]

export const USER_NAV_ITEMS: NavItem[] = [
  {
    id: 'user-overview',
    label: 'User Overview',
    path: '/user/overview',
    section: 'user',
    icon: LayoutDashboard,
    description: 'Identity, active session freshness, and personal risk posture.',
  },
  {
    id: 'device-register',
    label: 'Device Registration',
    path: '/user/devices/register',
    section: 'user',
    icon: PlusSquare,
    description: 'Bind a personal workstation to your identity for Zero Trust checks.',
  },
  {
    id: 'device-posture',
    label: 'Device Posture Status',
    path: '/user/devices/posture',
    section: 'user',
    icon: MonitorCheck,
    description: 'Inspect simulated endpoint compliance and assessment recency.',
  },
  {
    id: 'protected-resources',
    label: 'Protected Resources',
    path: '/user/resources',
    section: 'user',
    icon: FileLock2,
    description: 'Access PEP-enforced documents, notes, and sensitive workspaces.',
  },
  {
    id: 'user-decisions',
    label: 'Access Decision History',
    path: '/user/decisions',
    section: 'user',
    icon: History,
    description: 'Review request-level PERMIT, STEP_UP, and DENY explanations.',
  },
]

export const ADMIN_NAV_ITEMS: NavItem[] = [
  {
    id: 'admin-overview',
    label: 'Admin Overview',
    path: '/admin/overview',
    section: 'admin',
    icon: ShieldCheck,
    description: 'Platform-wide Zero Trust telemetry and administrative summary.',
  },
  {
    id: 'admin-users',
    label: 'User Management',
    path: '/admin/users',
    section: 'admin',
    icon: Users,
    description: 'Inspect registered users, manage roles, revoke sessions, and disable accounts.',
  },
  {
    id: 'admin-devices',
    label: 'Device Management',
    path: '/admin/devices',
    section: 'admin',
    icon: Laptop,
    description: 'Audit device inventory and update simulated compliance states.',
  },
  {
    id: 'admin-policies',
    label: 'Policy Management',
    path: '/admin/policies',
    section: 'admin',
    icon: FileCheck2,
    description: 'Configure database-backed PDP rules, sensitivity, and MFA mandates.',
  },
  {
    id: 'admin-risk',
    label: 'Risk Monitoring',
    path: '/admin/risk',
    section: 'admin',
    icon: Activity,
    description: 'Monitor deterministic risk scores, anomalies, and session risk adjustments.',
  },
  {
    id: 'admin-decisions',
    label: 'Access Decision Logs',
    path: '/admin/decisions',
    section: 'admin',
    icon: ShieldAlert,
    description: 'Inspect explainable PEP/PDP decision records across all principals.',
  },
  {
    id: 'admin-audit',
    label: 'Security Audit Logs',
    path: '/admin/audit-logs',
    section: 'admin',
    icon: ScrollText,
    description: 'Review immutable security events for auth, MFA, posture, and policy changes.',
  },
]

export const ALL_NAV_ITEMS: NavItem[] = [
  ...PUBLIC_NAV_ITEMS,
  ...USER_NAV_ITEMS,
  ...ADMIN_NAV_ITEMS,
]

