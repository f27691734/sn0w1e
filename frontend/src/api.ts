import axios from 'axios'
import { operationError } from './operation-diagnostics'

export type JobStatus = 'queued' | 'running' | 'completed' | 'failed'
export type ReviewStatus = 'pending' | 'confirmed' | 'false_positive'
export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface Job {
  id: string
  project_name: string
  status: JobStatus
  progress: number
  scanner: 'static' | 'mock'
  languages: string[]
  technologies: string[]
  warnings: string[]
  context_status: string
  context_summary: Record<string, number | string>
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
  engine: string
  analysis_kind: string
  rule_id: string | null
  cwe: string | null
  end_line: number | null
  column: number | null
  end_column: number | null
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
  weak_crypto: '弱密码算法', hardcoded_secret: '硬编码凭据',
  insecure_configuration: '不安全配置', dangerous_api: '危险 API',
  command_injection: '命令注入候选', sql_injection: 'SQL 注入候选',
  deserialization: '反序列化风险',
  mock_standard: '规范检查演示', mock_finding: '漏洞挖掘演示',
}

const client = axios.create({ baseURL: '/api/v1', timeout: 30_000, headers: { 'X-Review-Client': 'web' } })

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
    const message = error.response?.data?.error?.message
    if (typeof message === 'string') return operationError(message)
    if (error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT') {
      return '请求超时，服务端可能仍在处理。请先刷新任务状态，避免重复提交。'
    }
    return error.response?.status === 413 ? 'ZIP 超过 32 MiB。' : '请求失败，请重试。'
  }
  return '操作失败，请重试。'
}

export function formatTime(value: string | null): string {
  return value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—'
}


export interface CodeFile {
  id: string
  file_path: string
  language: string | null
  sha256: string
  size_bytes: number
  line_count: number
  parse_status: string
  reason: string | null
  root_type: string | null
  named_node_count: number | null
  parse_error_count: number
}

export const parseLabels: Record<string, string> = {
  parsed: '已解析', syntax_error: '语法错误', timeout: '解析超时',
  unsupported: '未支持的类型', excluded: '已排除', too_large: '超过大小限制', binary: '二进制内容',
}

export const scannerLabels = { static: '静态扫描', mock: 'Mock 演示' }

export interface Access {
  enabled:boolean
  name:string|null
  role:'local'|'admin'|'reader'|'operator'
  trace:boolean
  review:boolean
}
let credential = ''
export let access: Access
export async function identify(token:string) {
  credential = token
  try { access = await get<Access>('/access') }
  catch (error) { credential = ''; throw error }
}
client.interceptors.request.use(config => {
  if (credential) {
    if (!config.url?.startsWith('/') || config.url.startsWith('//')) throw new Error('Invalid API path')
    config.headers.Authorization='Bearer '+credential
  }
  return config
})
export async function reportFile(path:string) {
  if (!path.startsWith('/api/v1/reports/')) throw new Error('Invalid report path')
  return (await client.get<Blob>(path.slice(7), {responseType:'blob'})).data
}
export async function downloadReport(path:string) {
  const url = URL.createObjectURL(await reportFile(path))
  const link = document.createElement('a')
  link.href = url
  link.download = 'report.' + path.split('/').pop()
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}

export async function projectReport(jobId: string): Promise<Blob> {
  return (await client.get<Blob>('/code-review/jobs/' + encodeURIComponent(jobId) + '/report',
    { responseType: 'blob' })).data
}
