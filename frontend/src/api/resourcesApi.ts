import { apiClient } from './client'
import type {
  AdminReportRead,
  ResearchDocumentRead,
  ResourceItemRead,
  UserRead,
} from '../types/zeroTrust'

export const resourcesApi = {
  async listLabNotes(): Promise<ResourceItemRead[]> {
    const { data } = await apiClient.get<ResourceItemRead[]>('/resources/lab-notes')
    return data
  },

  async createLabNote(payload: {
    title: string
    content_body: string
  }): Promise<ResourceItemRead> {
    const { data } = await apiClient.post<ResourceItemRead>('/resources/lab-notes', payload)
    return data
  },

  async listResearchDocuments(): Promise<ResearchDocumentRead[]> {
    const { data } = await apiClient.get<ResearchDocumentRead[]>('/research-documents')
    return data
  },

  async uploadResearchDocument(formData: FormData): Promise<ResearchDocumentRead> {
    const { data } = await apiClient.post<ResearchDocumentRead>(
      '/research-documents',
      formData,
      {
        headers: { 'Content-Type': 'multipart/form-data' },
      },
    )
    return data
  },

  async downloadResearchDocument(documentId: string): Promise<Blob> {
    const { data } = await apiClient.get<Blob>(
      `/research-documents/${documentId}/download`,
      { responseType: 'blob' },
    )
    return data
  },

  async deleteResearchDocument(documentId: string): Promise<void> {
    await apiClient.delete(`/research-documents/${documentId}`)
  },

  async listAdminReports(): Promise<AdminReportRead[]> {
    const { data } = await apiClient.get<AdminReportRead[]>('/admin-reports')
    return data
  },

  async createAdminReport(payload: {
    report_code: string
    title: string
    report_type: string
    summary: string
    report_payload: Record<string, unknown>
  }): Promise<AdminReportRead> {
    const { data } = await apiClient.post<AdminReportRead>('/admin-reports', payload)
    return data
  },

  async listProtectedUsers(): Promise<UserRead[]> {
    const { data } = await apiClient.get<UserRead[]>('/users')
    return data
  },
}

