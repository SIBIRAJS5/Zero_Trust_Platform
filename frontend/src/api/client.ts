import axios, { AxiosHeaders } from 'axios'

/**
 * Centralized Axios client for FastAPI communication.
 *
 * Security boundaries:
 * - Access tokens are NEVER stored in localStorage or sessionStorage.
 * - Uses HttpOnly, SameSite=Lax server cookies (`withCredentials: true`) + CSRF header.
 * - No signing secrets or authorization decisions exist in React.
 */
export const API_BASE_URL: string =
  import.meta.env.VITE_API_BASE_URL ?? '/api/v1'

const CSRF_COOKIE_NAME = 'ztna_csrf_token'
const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

let selectedDeviceId: string | null = null
let onSessionInvalidated: ((reason: string) => void) | null = null

export function setClientActiveDeviceId(deviceId: string | null): void {
  selectedDeviceId = deviceId
}

export function getClientActiveDeviceId(): string | null {
  return selectedDeviceId
}

export function registerSessionInvalidatedHandler(
  handler: ((reason: string) => void) | null,
): void {
  onSessionInvalidated = handler
}

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') {
    return null
  }
  const encodedPrefix = `${encodeURIComponent(name)}=`
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim()
    if (trimmed.startsWith(encodedPrefix)) {
      return decodeURIComponent(trimmed.slice(encodedPrefix.length))
    }
  }
  return null
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
})

apiClient.interceptors.request.use((config) => {
  const headers = AxiosHeaders.from(config.headers)
  const method = (config.method ?? 'GET').toUpperCase()

  if (UNSAFE_METHODS.has(method)) {
    const csrfToken = readCookie(CSRF_COOKIE_NAME)
    if (csrfToken) {
      headers.set('X-CSRF-Token', csrfToken)
    }
  }

  if (selectedDeviceId) {
    headers.set('X-Device-ID', selectedDeviceId)
  }

  config.headers = headers
  return config
})

export interface NormalizedApiError {
  statusCode: number | null
  errorCode: string
  message: string
  requestId?: string
  details?: Record<string, unknown>
}

export function normalizeApiError(error: unknown): NormalizedApiError {
  if (axios.isAxiosError(error)) {
    const data = error.response?.data as
      | {
          error_code?: string
          message?: string
          request_id?: string
          details?: Record<string, unknown>
        }
      | undefined
    return {
      statusCode: error.response?.status ?? null,
      errorCode: data?.error_code ?? 'REQUEST_FAILED',
      message:
        data?.message ??
        error.message ??
        'Unable to reach the FastAPI security service.',
      requestId: data?.request_id,
      details: data?.details,
    }
  }
  return {
    statusCode: null,
    errorCode: 'UNEXPECTED_ERROR',
    message: 'An unexpected client error occurred.',
  }
}

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (axios.isAxiosError(error) && error.response?.status === 401) {
      const requestUrl = String(error.config?.url ?? '')
      // Do not treat bad login password or failed reauth attempt as session expiry redirect loop.
      const isCredentialSubmission =
        requestUrl.endsWith('/auth/login') || requestUrl.endsWith('/admin/reauthenticate')
      if (!isCredentialSubmission && onSessionInvalidated) {
        const errData = error.response?.data as { message?: string } | undefined
        onSessionInvalidated(
          errData?.message ?? 'Your server-side session is missing, expired, or revoked.',
        )
      }
    }
    return Promise.reject(error)
  },
)
