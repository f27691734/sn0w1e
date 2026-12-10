export interface TaskCounts {
  total: number; pending: number; running: number; completed: number; failed: number; cancelled: number
}
export interface AuditPhase {
  key: string; label: string; description: string; status: string; tasks: TaskCounts
}
export interface CoverageMetrics {
  assets: number; supported_in_scope: number; reviewed_files: number; empty_files: number
  blocked_files: number; failed_files: number; pending_files: number; simulated_files: number
  file_coverage: number | null; byte_coverage: number | null; baseline_complete: boolean
  units: number; reviewed_units: number; simulated_units: number; failed_units: number; pending_units: number
}
export interface AuditProgress {
  run_id: string; status: string; simulation: boolean; phase: string; phase_label: string; phase_number: number
  phases: AuditPhase[]; headline: string; elapsed_seconds: number; last_activity_at: string; idle_seconds: number
  active_work: {label: string; path: string | null; unit_ordinal: number | null}[]
  next_work: {label: string; path: string | null; unit_ordinal: number | null} | null
  baseline_calls: number; baseline_call_limit: number; investigation_calls: number; investigation_call_limit: number
  coverage: {initialized: boolean; simulation: boolean; metrics: CoverageMetrics} | null
  issues: {phase: string; source: 'unit' | 'task'; error_code: string; explanation: string; count: number; file_count: number; sample_paths: string[]}[]
  error_code: string | null
}
export interface DiagnosticPage {
  entries: {id: number; occurred_at: string; stage: string; kind: string; message: string; error_code: string | null; path: string | null; unit_ordinal: number | null}[]
  next_before: number | null
}

export function duration(seconds: number): string {
  if (seconds < 60) return `${Math.floor(seconds)} 秒`
  const minutes = Math.floor(seconds / 60)
  return minutes < 60 ? `${minutes} 分钟` : `${Math.floor(minutes / 60)} 小时 ${minutes % 60} 分钟`
}

export const phaseStatusLabels: Record<string, string> = {
  pending: '待执行', running: '进行中', completed: '已完成', warning: '已结束，有缺口',
  failed: '失败', paused: '已暂停', cancelled: '已取消', skipped: '未启用',
}
