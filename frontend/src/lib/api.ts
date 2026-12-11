import type {
  BatchScanResponse,
  HistoryDetail,
  HistoryList,
  PlatformStatus,
  ScanResponse,
  Stats,
} from '../types'

const BASE = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, '') || '/api'

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message)
    this.name = 'ApiError'
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${BASE}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers || {}),
      },
    })
  } catch {
    throw new ApiError('Cannot reach the analysis server. Check that the backend is running.', 0)
  }

  if (!response.ok) {
    let message = `Request failed (HTTP ${response.status})`
    try {
      const data = await response.json()
      if (data?.detail) message = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // keep the generic message
    }
    throw new ApiError(message, response.status)
  }
  return (await response.json()) as T
}

const post = (path: string, body: unknown) =>
  request<ScanResponse>(path, { method: 'POST', body: JSON.stringify(body) })

export const api = {
  scanUrl: (input: string, save = true) => post('/scan/url', { input, save }),
  scanMessage: (input: string, save = true) => post('/scan/message', { input, save }),
  scanBatch: (inputs: string[], save = true) =>
    request<BatchScanResponse>('/scan/batch', { method: 'POST', body: JSON.stringify({ inputs, save }) }),
  listHistory: (params: {
    search?: string
    classification?: string
    scan_type?: string
    limit?: number
    offset?: number
  } = {}) => {
    const query = new URLSearchParams()
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== '') query.set(key, String(value))
    })
    return request<HistoryList>(`/history?${query.toString()}`)
  },
  getHistory: (id: string) => request<HistoryDetail>(`/history/${encodeURIComponent(id)}`),
  deleteHistory: (id: string) =>
    request<{ deleted: string }>(`/history/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  clearHistory: () => request<{ deleted: number }>('/history', { method: 'DELETE' }),
  stats: () => request<Stats>('/history/stats'),
  status: () => request<PlatformStatus>('/status'),
}
