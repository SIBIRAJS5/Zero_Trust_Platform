import { apiClient } from './client'
import type {
  AuditEventRead,
  ComplianceStatus,
  DecisionLogRead,
  DeviceRead,
  PolicyAuditLogRead,
  PolicyCreatePayload,
  PolicyRead,
  RoleName,
  SessionRead,
  UserRead,
} from '../types/zeroTrust'

export const adminApi = {
  async reauthenticate(payload: { password: string; otp_code?: string }): Promise<void> {
    await apiClient.post('/admin/reauthenticate', payload)
  },

  async listUsers(): Promise<UserRead[]> {
    const { data } = await apiClient.get<UserRead[]>('/admin/users')
    return data
  },

  async updateUserRole(userId: string, roleName: RoleName, reason: string): Promise<void> {
    await apiClient.patch(`/admin/users/${userId}/role`, {
      role_name: roleName,
      reason,
    })
  },

  async disableUser(userId: string): Promise<void> {
    await apiClient.post(`/admin/users/${userId}/disable`)
  },

  async enableUser(userId: string): Promise<void> {
    await apiClient.post(`/admin/users/${userId}/enable`)
  },

  async revokeAllUserSessions(userId: string, reason = 'admin_revoked'): Promise<void> {
    await apiClient.post(`/admin/users/${userId}/revoke-sessions`, { reason })
  },

  async listAllDevices(): Promise<DeviceRead[]> {
    const { data } = await apiClient.get<DeviceRead[]>('/admin/devices')
    return data
  },

  async updateDevicePosture(
    deviceId: string,
    payload: { compliance_status: ComplianceStatus; reason: string },
  ): Promise<DeviceRead> {
    const { data } = await apiClient.patch<DeviceRead>(
      `/admin/devices/${deviceId}/posture`,
      payload,
    )
    return data
  },

  async listPolicies(includeDisabled = true): Promise<PolicyRead[]> {
    const { data } = await apiClient.get<PolicyRead[]>('/admin/policies', {
      params: { include_disabled: includeDisabled },
    })
    return data
  },

  async createPolicy(payload: PolicyCreatePayload): Promise<PolicyRead> {
    const { data } = await apiClient.post<PolicyRead>('/admin/policies', payload)
    return data
  },

  async updatePolicy(
    policyId: string,
    payload: Partial<Pick<PolicyCreatePayload, 'description' | 'risk_threshold' | 'deny_risk_threshold' | 'priority' | 'require_mfa'>>,
  ): Promise<PolicyRead> {
    const { data } = await apiClient.patch<PolicyRead>(
      `/admin/policies/${policyId}`,
      payload,
    )
    return data
  },

  async activatePolicy(policyId: string): Promise<PolicyRead> {
    const { data } = await apiClient.post<PolicyRead>(
      `/admin/policies/${policyId}/activate`,
    )
    return data
  },

  async deactivatePolicy(policyId: string): Promise<PolicyRead> {
    const { data } = await apiClient.post<PolicyRead>(
      `/admin/policies/${policyId}/deactivate`,
    )
    return data
  },

  async listPolicyAuditLogs(policyId?: string): Promise<PolicyAuditLogRead[]> {
    const { data } = await apiClient.get<PolicyAuditLogRead[]>('/admin/policies/audit-logs', {
      params: policyId ? { policy_id: policyId } : undefined,
    })
    return data
  },

  async listAdminDecisions(filters?: {
    outcome?: string
    resource_id?: string
    limit?: number
  }): Promise<DecisionLogRead[]> {
    const { data } = await apiClient.get<DecisionLogRead[]>('/admin/decisions', {
      params: filters,
    })
    return data
  },

  async listAuditEvents(filters?: {
    event_type?: string
    decision?: string
    limit?: number
  }): Promise<AuditEventRead[]> {
    const { data } = await apiClient.get<AuditEventRead[]>('/admin/audit-events', {
      params: filters,
    })
    return data
  },

  async listSessions(activeOnly = false): Promise<SessionRead[]> {
    const { data } = await apiClient.get<SessionRead[]>('/admin/sessions', {
      params: { active_only: activeOnly },
    })
    return data
  },

  async revokeSession(sessionId: string, reason = 'admin_revoked'): Promise<void> {
    await apiClient.post(`/admin/sessions/${sessionId}/revoke`, { reason })
  },

  async updateSessionRisk(
    sessionId: string,
    payload: { risk_adjustment: number; reason: string; invalidate_mfa: boolean },
  ): Promise<SessionRead> {
    const { data } = await apiClient.post<SessionRead>(
      `/auth/sessions/${sessionId}/risk`,
      payload,
    )
    return data
  },
}

