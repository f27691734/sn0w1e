import type { Severity } from './api'

export interface AgentRun {
  id: string
  job_id: string
  status: string
  mode: string
  provider: string
  model: string
  model_calls: number
  tool_calls: number
  context_budget: number
  max_candidates: number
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
  likely_vulnerable: '倾向存在风险', likely_false_positive: '倾向误报', needs_review: '证据待核实',
}
export const agentStatusLabels: Record<string, string> = {
  queued: '等待 Agent', running: '调查中', completed: '审计完成', failed: '审计失败',
}
