export interface AuditReport {
  id: string
  job_id: string
  project_name: string
  status: string
  options: { statuses: string[]; severities: string[]; include_ai: boolean }
  artifacts: Record<string, { size: number; sha256: string }>
  snapshot_sha256: string | null
  metrics: { findings?: number; reviewed?: number; reviewed_false_positive_ratio?: number | null;
    resolved_call_ratio?: number | null; ai_evidence_complete_ratio?: number | null }
  warnings: string[]
  error: string | null
  created_at: string
  finished_at: string | null
}

export const reportStatusLabels: Record<string, string> = {
  queued: '排队中', running: '生成中', completed: '已生成', failed: '生成失败',
}
export const reportFormats = ['html', 'pdf', 'json', 'sarif'] as const
export function reportDownload(id: string, format: string) {
  return '/api/v1/reports/' + id + '/download/' + format
}
