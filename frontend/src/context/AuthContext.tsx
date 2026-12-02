import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { authApi } from '../api/authApi'
import {
  registerSessionInvalidatedHandler,
  setClientActiveDeviceId,
} from '../api/client'
import { devicesApi } from '../api/devicesApi'
import type { AuthenticatedPrincipalResponse, DeviceRead } from '../types/zeroTrust'

const DEVICE_SESSION_KEY = 'ztna_active_device_id'

interface AuthContextValue {
  principal: AuthenticatedPrincipalResponse | null
  devices: DeviceRead[]
  activeDeviceId: string | null
  authLoading: boolean
  sessionNotice: string | null
  setActiveDeviceId: (deviceId: string | null) => void
  clearSessionNotice: () => void
  refreshSession: () => Promise<AuthenticatedPrincipalResponse | null>
  refreshDevices: () => Promise<DeviceRead[]>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [principal, setPrincipal] = useState<AuthenticatedPrincipalResponse | null>(null)
  const [devices, setDevices] = useState<DeviceRead[]>([])
  const [activeDeviceId, setActiveDeviceIdState] = useState<string | null>(() => {
    const stored =
      typeof window !== 'undefined' ? window.sessionStorage.getItem(DEVICE_SESSION_KEY) : null
    if (stored) {
      setClientActiveDeviceId(stored)
    }
    return stored
  })
  const [authLoading, setAuthLoading] = useState(true)
  const [sessionNotice, setSessionNotice] = useState<string | null>(null)

  const setActiveDeviceId = useCallback((deviceId: string | null) => {
    setActiveDeviceIdState(deviceId)
    setClientActiveDeviceId(deviceId)
    if (typeof window !== 'undefined') {
      if (deviceId) {
        window.sessionStorage.setItem(DEVICE_SESSION_KEY, deviceId)
      } else {
        window.sessionStorage.removeItem(DEVICE_SESSION_KEY)
      }
    }
  }, [])

  const refreshDevices = useCallback(async (): Promise<DeviceRead[]> => {
    try {
      const list = await devicesApi.listMyDevices()
      setDevices(list)
      setActiveDeviceIdState((current) => {
        if (current && list.some((d) => d.id === current)) {
          return current
        }
        const firstId = list[0]?.id ?? null
        setClientActiveDeviceId(firstId)
        if (typeof window !== 'undefined') {
          if (firstId) {
            window.sessionStorage.setItem(DEVICE_SESSION_KEY, firstId)
          } else {
            window.sessionStorage.removeItem(DEVICE_SESSION_KEY)
          }
        }
        return firstId
      })
      return list
    } catch {
      setDevices([])
      return []
    }
  }, [])

  const refreshSession = useCallback(async (): Promise<AuthenticatedPrincipalResponse | null> => {
    setAuthLoading(true)
    try {
      const me = await authApi.getMe()
      setPrincipal(me)
      setSessionNotice(null)
      await refreshDevices()
      return me
    } catch {
      setPrincipal(null)
      setDevices([])
      return null
    } finally {
      setAuthLoading(false)
    }
  }, [refreshDevices])

  const logout = useCallback(async () => {
    try {
      await authApi.logout()
    } finally {
      setPrincipal(null)
      setDevices([])
      setSessionNotice('You have been logged out and your server-side session was revoked.')
    }
  }, [])

  useEffect(() => {
    registerSessionInvalidatedHandler((reason) => {
      setPrincipal(null)
      setDevices([])
      setSessionNotice(reason)
    })
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) {
        void refreshSession()
      }
    })
    return () => {
      cancelled = true
      registerSessionInvalidatedHandler(null)
    }
  }, [refreshSession])

  const value = useMemo<AuthContextValue>(
    () => ({
      principal,
      devices,
      activeDeviceId,
      authLoading,
      sessionNotice,
      setActiveDeviceId,
      clearSessionNotice: () => setSessionNotice(null),
      refreshSession,
      refreshDevices,
      logout,
    }),
    [
      principal,
      devices,
      activeDeviceId,
      authLoading,
      sessionNotice,
      setActiveDeviceId,
      refreshSession,
      refreshDevices,
      logout,
    ],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside <AuthProvider>')
  }
  return ctx
}

