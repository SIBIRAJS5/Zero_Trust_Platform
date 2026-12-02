import { apiClient } from './client'
import type {
  AuthenticatedPrincipalResponse,
  DecisionLogRead,
  LoginResponse,
  MfaEnrollResponse,
  MfaStatusResponse,
  MfaVerifyResponse,
  SessionRead,
  UserRead,
} from '../types/zeroTrust'

export const authApi = {
  async register(payload: {
    username: string
    email: string
    password: string
  }): Promise<UserRead> {
    const { data } = await apiClient.post<UserRead>('/auth/register', payload)
    return data
  },

  async login(payload: { username: string; password: string }): Promise<LoginResponse> {
    const { data } = await apiClient.post<LoginResponse>('/auth/login', payload, {
      headers: { 'X-Auth-Transport': 'cookie' },
    })
    return data
  },

  async logout(): Promise<void> {
    await apiClient.post('/auth/logout')
  },

  async getMe(): Promise<AuthenticatedPrincipalResponse> {
    const { data } = await apiClient.get<AuthenticatedPrincipalResponse>('/auth/me')
    return data
  },

  async getMfaStatus(): Promise<MfaStatusResponse> {
    const { data } = await apiClient.get<MfaStatusResponse>('/auth/mfa/status')
    return data
  },

  async enrollMfa(): Promise<MfaEnrollResponse> {
    const { data } = await apiClient.post<MfaEnrollResponse>('/auth/mfa/enroll')
    return data
  },

  async enableMfa(otpCode: string): Promise<MfaVerifyResponse> {
    const { data } = await apiClient.post<MfaVerifyResponse>('/auth/mfa/enable', {
      otp_code: otpCode,
    })
    return data
  },

  async verifyMfa(otpCode: string): Promise<MfaVerifyResponse> {
    const { data } = await apiClient.post<MfaVerifyResponse>('/auth/mfa/verify', {
      otp_code: otpCode,
    })
    return data
  },

  async getMySessions(): Promise<SessionRead[]> {
    const { data } = await apiClient.get<SessionRead[]>('/auth/sessions')
    return data
  },

  async revokeSession(sessionId: string, reason = 'user_revoked'): Promise<void> {
    await apiClient.post(`/auth/sessions/${sessionId}/revoke`, { reason })
  },

  async getMyDecisions(limit = 50): Promise<DecisionLogRead[]> {
    const { data } = await apiClient.get<DecisionLogRead[]>('/auth/decisions', {
      params: { limit },
    })
    return data
  },
}

