import axios from 'axios'

export type JobStatus = 'queued' | 'running' | 'completed' | 'failed'
export type ReviewStatus = 'pending' | 'confirmed' | 'false_positive'
export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface Job {
  id: string
  project_name: string
  status: JobStatus
  progress: number
  languages: string[]
  standards: boolean
  discovery: boolean
  error: string | null
  created_at: string
  finished_at: string | null
}

export interface Finding {
  id: string
  job_id: string
  finding_type: string
  severity: Severity
  confidence: number
  status: ReviewStatus
  title: string
  file_path: string
  line: number
}

export interface FindingDetail extends Finding {
  description: string
  recommendation: string
  evidence: { file_path: string; line: number; snippet: string }[]
  reviews: { id: string; status: ReviewStatus; note: string; created_at: string }[]
}

export interface ScanEvent {
  id: number
  event: string
  message: string
  created_at: string
}

export interface Statistics {
  jobs: number
  findings: number
  job_statuses: Record<string, number>
  severities: Record<string, number>
  finding_types: Record<string, number>
  trend: { date: string; count: number }[]
}

export const jobLabels: Record<JobStatus, string> = {
  queued: '排队中', running: '扫描中', completed: '已完成', failed: '失败',
}

export const severityLabels: Record<Severity, string> = {
  critical: '严重', high: '高危', medium: '中危', low: '低危',
}

export const reviewLabels: Record<ReviewStatus, string> = {
  pending: '待审核', confirmed: '已确认', false_positive: '误报',
}

export const findingTypeLabels: Record<string, string> = {
  mock_standard: '规范检查演示', mock_finding: '漏洞挖掘演示',
}

const client = axios.create({ baseURL: '/api/v1', timeout: 30_000 })

export async function get<T>(url: string, params?: Record<string, unknown>): Promise<T> {
  const response = await client.get<{ data: T }>(url, { params })
  return response.data.data
}

export async function post<T>(url: string, body: unknown): Promise<T> {
  const response = await client.post<{ data: T }>(url, body)
  return response.data.data
}

export function errorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    return error.response?.data?.error?.message
      ?? (error.response?.status === 413 ? 'ZIP 超过 32 MiB。' : '请求失败，请重试。')
  }
  return '操作失败，请重试。'
}

export function formatTime(value: string | null): string {
  return value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—'
}
