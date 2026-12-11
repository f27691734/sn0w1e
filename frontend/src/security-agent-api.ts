export interface Operation {
  operation_id: string
  snapshot_id: string
  status: string
  identity: { model: string; simulation: boolean }
  request: { policy: { trace_enabled: boolean } }
  error_code?: string
}
export const operationLabels: Record<string, string> = {
  queued: '等待执行', running: '信息收集中', paused: '已暂停', phase_1_completed: '信息收集完成',
  failed: '失败', cancelled: '已取消', artifacts_validated: '产物已校验', awaiting_artifact_validation: '等待校验',
}
