import type { Severity } from './api'

export interface AgentRun {
  engine_version?: 'v1' | 'v2'
  id: string
  job_id: string
  status: string
  mode: string
  provider: string
  model: string
  model_calls: number
  report_model_calls?: number
  tool_calls: number
  context_budget: number
  max_candidates: number
  trace_enabled: boolean
  trace_bytes: number
  trace_truncated: boolean
  summary: string | null
  error: string | null
  warnings: string[]
  created_at: string
  finished_at: string | null
}

export interface AgentAssessment {
  id: string
  run_id: string
  candidate_id: string
  finding_id: string | null
  verdict: string
  severity: Severity
  confidence: number
  rationale: string
  recommendation: string
  evidence_complete: boolean
  evidence: { id: string; file_path: string; line: number; sha256: string; role: string; snippet: string }[]
}

export const verdictLabels: Record<string, string> = {
  no_issue: '本次未发现安全问题', needs_context: '待补充证据',
  likely_vulnerable: '倾向存在风险', likely_false_positive: '倾向误报', needs_review: '证据待核实',
}
export const agentStatusLabels: Record<string, string> = {
  queued: '等待 Agent', running: '调查中', completed: '审计完成', failed: '审计失败',
  paused: '已暂停', incomplete: '审计有缺口', cancelled: '已取消',
}

export interface AgentTraceSummary {
  id: number
  kind: string
  model_call: number | null
  tool_call_id: string | null
  tool_name: string | null
  payload_bytes: number
  truncated: boolean
  created_at: string
}

export interface TraceMessage { role?: string; content?: unknown; tool_calls?: unknown; tool_call_id?: string }
export interface TracePayload {
  request?: { model?: string; messages?: TraceMessage[]; [key: string]: unknown }
  message?: TraceMessage
  body?: string
  raw_result?: unknown
  delivered_message?: TraceMessage
  delivered_in_full?: boolean
  elapsed_ms?: number
  notice?: string
  [key: string]: unknown
}
export interface AgentTraceDetail extends AgentTraceSummary { payload: TracePayload }
export interface AgentTracePage {
  enabled: boolean
  saved_bytes: number
  truncated: boolean
  entries: AgentTraceSummary[]
}
