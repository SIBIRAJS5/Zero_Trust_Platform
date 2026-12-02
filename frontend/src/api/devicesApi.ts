import { apiClient } from './client'
import type { DevicePostureHistoryRead, DeviceRead } from '../types/zeroTrust'

export const devicesApi = {
  async registerDevice(payload: {
    device_name: string
    operating_system: string
  }): Promise<DeviceRead> {
    const { data } = await apiClient.post<DeviceRead>('/devices/register', payload)
    return data
  },

  async listMyDevices(): Promise<DeviceRead[]> {
    const { data } = await apiClient.get<DeviceRead[]>('/devices')
    return data
  },

  async getDeviceHistory(deviceId: string): Promise<DevicePostureHistoryRead[]> {
    const { data } = await apiClient.get<DevicePostureHistoryRead[]>(
      `/devices/${deviceId}/history`,
    )
    return data
  },

  async unregisterDevice(deviceId: string): Promise<DeviceRead> {
    const { data } = await apiClient.post<DeviceRead>(`/devices/${deviceId}/unregister`)
    return data
  },
}

