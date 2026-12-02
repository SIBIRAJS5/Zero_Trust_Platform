export type DecisionOutcome = 'PERMIT' | 'DENY' | 'STEP_UP'

export type ResourceSensitivity = 'public' | 'internal' | 'confidential' | 'restricted'

export type RegistrationStatus = 'REGISTERED' | 'UNREGISTERED' | 'REVOKED'

export type ComplianceStatus = 'COMPLIANT' | 'NON_COMPLIANT' | 'UNKNOWN'

export type RoleName = 'ADMIN' | 'RESEARCHER' | 'STUDENT'

export interface RoleSummaryRead {
  id: string
  name: string
  description: string | null
  is_system: boolean
}

export interface PermissionRead {
  id: string
  resource: string
  action: string
  description: string | null
}

export interface UserRead {
  id: string
  username: string
  email: string
  is_active: boolean
  account_status: 'ACTIVE' | 'DISABLED'
  role_id: string
  role: RoleSummaryRead | null
  mfa_enabled: boolean
  attributes: Record<string, unknown>
  disabled_at: string | null
  last_login_at: string | null
  created_at: string
  updated_at: string
}

export interface AuthenticatedPrincipalResponse {
  user: UserRead
  session_id: string
  role: string
  permissions: PermissionRead[]
  mfa_verified: boolean
  mfa_verified_at: string | null
}

export interface LoginResponse {
  token_type: string
  expires_in: number
  session_id: string
  user: UserRead
}

export interface MfaStatusResponse {
  mfa_enabled: boolean
  has_pending_enrollment: boolean
  enrolled_at: string | null
  last_verified_at: string | null
  session_mfa_verified: boolean
  session_mfa_verified_at: string | null
}

export interface MfaEnrollResponse {
  secret: string
  provisioning_uri: string
  qr_code_base64: string
  qr_code_data_uri: string
  issuer: string
  account_name: string
}

export interface MfaVerifyResponse {
  verified: boolean
  mfa_enabled: boolean
  session_id: string
  mfa_verified_at: string
  message: string
}

export interface DeviceRead {
  id: string
  owner_id: string
  device_name: string
  operating_system: string
  registration_status: RegistrationStatus
  compliance_status: ComplianceStatus
  is_simulated: boolean
  last_assessed_at: string | null
  created_at: string
  updated_at: string
}

export interface DevicePostureHistoryRead {
  id: string
  device_id: string
  actor_user_id: string | null
  previous_registration_status: string | null
  new_registration_status: string
  previous_compliance_status: string | null
  new_compliance_status: string
  is_simulated: boolean
  reason: string | null
  assessed_at: string
}

export interface ResourceItemRead {
  id: string
  resource_category: string
  title: string
  sensitivity: string
  content_body: string
  file_name: string | null
  created_by_id: string | null
  created_at: string
  updated_at: string
  decision_id: string | null
  policy_id: string | null
}

export interface ResearchDocumentRead {
  id: string
  title: string
  description: string | null
  original_filename: string
  content_type: string
  size_bytes: number
  sha256_digest: string
  sensitivity: string
  uploaded_by_id: string | null
  last_accessed_at: string | null
  created_at: string
  updated_at: string
  decision_id: string | null
  policy_id: string | null
}

export interface AdminReportRead {
  id: string
  report_code: string
  title: string
  report_type: string
  sensitivity: string
  summary: string
  report_payload: Record<string, unknown>
  generated_by_id: string | null
  last_accessed_at: string | null
  created_at: string
  updated_at: string
  decision_id: string | null
  policy_id: string | null
}

export interface PolicyRead {
  id: string
  policy_id: string
  policy_name: string
  description: string
  resource: string
  allowed_actions: string[]
  subject_conditions: {
    roles: string[]
    attributes: Record<string, unknown>
  }
  device_conditions: {
    require_registered: boolean
    require_compliant: boolean
  }
  context_conditions: {
    allowed_network_zones: string[]
    step_up_network_zones: string[]
    allowed_utc_hours: [number, number] | null
  }
  risk_threshold: number
  deny_risk_threshold: number
  require_mfa: boolean
  decision: DecisionOutcome
  priority: number
  is_enabled: boolean
  version: number
  updated_at: string
}

export interface PolicyCreatePayload {
  policy_id: string
  policy_name: string
  description: string
  resource: string
  allowed_actions: string[]
  subject_conditions: {
    roles: string[]
    attributes: Record<string, unknown>
  }
  device_conditions: {
    require_registered: boolean
    require_compliant: boolean
  }
  context_conditions: {
    allowed_network_zones: string[]
    step_up_network_zones: string[]
    allowed_utc_hours: [number, number] | null
  }
  risk_threshold: number
  deny_risk_threshold: number
  require_mfa: boolean
  decision: DecisionOutcome
  priority: number
  is_enabled: boolean
}

export interface PolicyAuditLogRead {
  id: string
  changed_at: string
  policy_id: string
  actor_user_id: string | null
  change_type: string
  outcome: string
  reason_code: string
}

export interface DecisionLogRead {
  id: string
  evaluated_at: string
  request_id: string | null
  user_id: string | null
  session_id: string | null
  device_id: string | null
  resource_id: string
  action: string
  outcome: DecisionOutcome
  policy_id: string
  reason_code: string
  risk_score: number
  context_summary: Record<string, unknown>
  evaluated_inputs: Record<string, unknown>
}

export interface AuditEventRead {
  id: string
  occurred_at: string
  request_id: string | null
  event_type: string
  actor_user_id: string | null
  resource_type: string
  resource_id: string | null
  action: string
  decision: string
  reason_code: string
  details: Record<string, unknown>
}

export interface SessionRead {
  id: string
  user_id: string
  issued_at: string
  expires_at: string
  is_revoked: boolean
  revoked_at: string | null
  revoked_reason: string | null
  last_seen_at: string | null
  mfa_verified_at: string | null
  risk_adjustment: number
  risk_adjustment_reason: string | null
}
