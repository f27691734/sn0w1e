export interface Operation {
  operation_id: string
  snapshot_id: string
  status: string
  phase: number
  identity: { model: string; simulation: boolean }
  request: { execution_kind: string; policy: { trace_enabled: boolean } }
  error_code?: string
}
export const operationLabels: Record<string, string> = {
  queued: '等待执行', running: '执行中', paused: '已暂停', phase_1_completed: '信息收集完成', phase_2_completed: '威胁面分析完成', phase_3_completed: '代码调查完成', phase_3_completed_with_gaps: '代码调查完成（有覆盖缺口）',
  failed: '失败', cancelled: '已取消', artifacts_validated: '产物已校验', awaiting_artifact_validation: '等待校验',
}

export interface OperationRow {
  id:string
  project_name:string
  created_at:string
  state:Operation
}

export const phases = ['信息收集','威胁面分析','代码调查']
export function stageCount(op:Operation) {
  return op.request?.execution_kind==='information_collection'?1:op.request?.execution_kind==='threat_surface'?2:3
}
