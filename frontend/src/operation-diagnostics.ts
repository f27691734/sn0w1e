/** Render only stable labels and numeric metadata from public events. */
const failures: Record<string, string> = {
  storage_capacity_exhausted: '存储空间或配额已用尽，请检查数据卷可用空间和 inode',
  storage_not_writable: '无法写入存储目录，请检查目录权限和只读挂载',
  storage_io_failed: '存储读写失败，请检查挂载与存储服务',
  database_operation_failed: '数据库操作失败，请检查数据库和连接状态',
  upload_invalid: '上传内容为空或超出限制，请检查 ZIP 文件',
  model_request_failed: '模型请求或响应校验失败',
  model_action_invalid: '模型动作不符合当前工具协议',
  model_response_invalid: '模型响应处理失败',
  stage_submission_invalid: '阶段提交清单未通过校验',
  artifact_metadata_or_integrity_invalid: '文档原件或服务端元数据损坏，请检查存储与备份',
  artifact_manifest_integrity_failed: '阶段清单或已发布的文档校验失败，无法交付下游',
  artifact_submission_scope_invalid: '提交信息与当前任务或会话不一致',
  artifact_manifest_scope_invalid: '阶段清单与原任务记录不一致',
  artifact_contract_failed: '文档校验或修复失败，请查看产物校验错误',
  recon_tasks_incomplete: '信息收集有未完成的子任务，请查看失败原因',
  threat_tasks_incomplete: '接口评估有未完成的子任务',
  audit_tasks_incomplete: '代码调查有未完成的子任务',
  model_context_budget_exhausted: '请求超过上下文预算，发送前已停止',
  model_attempt_budget_exhausted: '模型调用次数已达任务上限',
  tool_call_budget_exhausted: '工具调用次数将超出会话上限，本批未执行',
  repeated_tool_budget_exhausted: '相同参数的工具请求超过重复上限',
  iteration_budget_exhausted: '会话已达到最大轮数',
  session_time_budget_exhausted: '会话执行时间已用完',
  worker_soft_timeout: '后台任务超过单轮时间限制',
  work_recovery_exhausted: '后台任务多次中断，已达到恢复次数上限',
  tool_call_id_replayed: '发现重复工具请求 ID，本批未执行',
  frozen_configuration_changed: '当前配置与保存进度时的配置不一致',
}

export function operationError(code: string) {
  return failures[code] ? failures[code] + ' · ' + code : code
}

export function modelFailureHint(failure: Record<string, unknown>) {
  const errors = failure.validation_errors
  const status = failure.http_status
  const reason = failure.reason
  if (reason === 'tool_batch_limit' || (Array.isArray(errors) &&
      errors.some(e => e?.path === 'tool_calls' && e?.type === 'too_long'))) {
    const count = typeof failure.tool_call_count === 'number' && failure.tool_call_count > 0
      ? `（${failure.tool_call_count} 个）` : ''
    return `模型单次返回的工具请求数量${count}超过平台上限，本批未执行。延长超时无效。`
  }
  if (failure.remote_error_code === 'context_length_exceeded') return '模型服务拒绝了超出上下文窗口的请求。'
  if (failure.remote_error_code === 'insufficient_quota') return '模型服务报告配额不足。'
  if (status === 401 || status === 403) return '请核对模型服务凭据和模型访问权限。'
  if (status === 429) return '模型服务限流，请稍后再试。'
  if (typeof status === 'number' && status >= 500) return `模型服务或网关返回 HTTP ${status}，请检查服务状态。`
  if (typeof status === 'number' && status >= 400) return `模型服务拒绝了请求（HTTP ${status}），请核对接口及请求参数。`
  if (failure.cause === 'ReadTimeout') return '等待模型响应超时。'
  if (['ConnectTimeout', 'ConnectError'].includes(String(failure.cause))) return '连接模型服务失败，请检查服务地址及网络。'
  if (failure.finish_reason === 'length') return '模型输出达到长度限制，响应未完成。'
  if (failure.finish_reason === 'content_filter') return '模型服务停止了本次输出。'
  if (failure.cause === 'StreamError') return '流式响应不完整或格式异常，本次响应中的工具请求均未执行。'
  if (reason === 'duplicate_key') return '响应包含重复 JSON 字段，平台已拒绝这条响应。'
  if (reason === 'non_finite_number') return '响应包含无效的数值。'
  if (reason === 'response_too_large' || reason === 'size') return '模型响应超过接收大小上限。'
  if (reason === 'invalid_action') return '模型返回的动作不符合 JSON Actions 协议。'
  if (reason === 'json_invalid') return '模型未返回完整、可解析的 JSON。'
  if (reason === 'inconsistent_finish') return '模型返回的结束原因与工具列表不一致。'
  if (reason === 'empty_output') return '模型返回了空内容。'
  if (reason === 'invalid_envelope') return '响应与预期的模型接口格式不符。'
  return '模型调用失败，请查看下方诊断。'
}
