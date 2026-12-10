<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, formatTime, get } from '../api'
import { duration, phaseStatusLabels, type AuditProgress, type DiagnosticPage } from '../agent-v2-progress'

const props = defineProps<{ progress: AuditProgress }>()
const current = computed(() => props.progress.phases.find(item => item.key === props.progress.phase))
const metrics = computed(() => props.progress.coverage?.metrics)
const handled = computed(() => metrics.value ? metrics.value.reviewed_units + metrics.value.simulated_units + metrics.value.failed_units : 0)
const stageTotal = computed(() => props.progress.phase === 'baseline' ? metrics.value?.units ?? 0 : current.value?.tasks.total ?? 0)
const stageHandled = computed(() => props.progress.phase === 'baseline' ? handled.value : (current.value?.tasks.completed ?? 0) + (current.value?.tasks.failed ?? 0))
const percent = computed(() => stageTotal.value ? Math.min(100, Math.round(stageHandled.value / stageTotal.value * 1000) / 10) : 0)
const upcoming = computed(() => props.progress.phases.filter(item => item.status === 'pending' && item.key !== props.progress.phase).map(item => item.label).slice(0, 3))
const diagnostics = ref<DiagnosticPage>({ entries: [], next_before: null })
const loading = ref(false)
const error = ref('')
let generation = 0
watch(() => props.progress.run_id, () => {
  generation++; diagnostics.value = { entries: [], next_before: null }; error.value = ''; loading.value = false
})
onBeforeUnmount(() => { generation++ })
async function loadDiagnostics(older = false) {
  const stamp = generation
  const runId = props.progress.run_id
  loading.value = true; error.value = ''
  try {
    const result = await get<DiagnosticPage>('/agent-v2/runs/' + runId + '/diagnostics', {
      limit: 50, ...(older && diagnostics.value.next_before ? { before: diagnostics.value.next_before } : {}),
    })
    if (stamp !== generation || runId !== props.progress.run_id) return
    diagnostics.value = older ? { entries: [...diagnostics.value.entries, ...result.entries], next_before: result.next_before } : result
  } catch (cause) { if (stamp === generation) error.value = errorMessage(cause) }
  finally { if (stamp === generation) loading.value = false }
}
function toggleDiagnostics(event: Event) {
  if ((event.target as HTMLDetailsElement).open && !diagnostics.value.entries.length) void loadDiagnostics()
}
</script>

<template>
  <section class="audit-progress" aria-label="AI 审计整体进度">
    <h4>整体进度 · {{ progress.phase === 'done' ? '流程已结束' : `第 ${progress.phase_number} / ${progress.phases.length} 阶段：${progress.phase_label}` }}</h4>
    <p class="headline" aria-live="polite">{{ progress.headline }}</p>
    <p class="subtitle">已用 {{ duration(progress.elapsed_seconds) }}（包含排队与暂停） · 最近活动 {{ formatTime(progress.last_activity_at) }}</p>
    <ol class="phase-list" aria-label="审计阶段">
      <li v-for="phase in progress.phases" :key="phase.key" :class="phase.status" :aria-current="phase.key === progress.phase ? 'step' : undefined">
        <strong>{{ phase.label }}</strong><span>{{ phaseStatusLabels[phase.status] ?? phase.status }}</span>
      </li>
    </ol>
    <p v-if="current">{{ current.description }}</p>
    <template v-if="stageTotal">
      <p>{{ progress.phase === 'baseline' ? '本阶段片段已处理' : '本阶段任务已结束' }} {{ stageHandled }} / {{ stageTotal }}</p>
      <el-progress :percentage="percent" :show-text="false" />
      <p class="subtitle">本阶段处理进度包含失败尝试；成功审阅量和异常另行列出。各阶段耗时不同，不将阶段数换算为整体时间百分比。</p>
    </template>
    <p v-else-if="current?.status === 'running'">本阶段工作量仍在整理，完成后进入下一阶段。</p>
    <div v-if="current?.tasks.total && progress.phase !== 'baseline'" class="counts">
      <span>任务成功 {{ current.tasks.completed }}</span><span>执行中 {{ current.tasks.running }}</span>
      <span>待处理 {{ current.tasks.pending }}</span><span>失败 {{ current.tasks.failed }}</span><span v-if="current.tasks.cancelled">取消 {{ current.tasks.cancelled }}</span>
    </div>
    <p v-if="metrics && progress.phase === 'baseline'">片段成功审阅 {{ metrics.reviewed_units }}<template v-if="metrics.simulated_units"> · 模拟处理 {{ metrics.simulated_units }}</template> · 失败 {{ metrics.failed_units }} · 待完成 {{ metrics.pending_units }}</p>
    <p v-for="(work, index) in progress.active_work" :key="index">正在处理：{{ work.label }}<span v-if="work.path" class="location"> · {{ work.path }}</span></p>
    <p v-if="progress.next_work" class="location">待完成片段：{{ progress.next_work.path }} · 第 {{ (progress.next_work.unit_ordinal ?? 0) + 1 }} 片段（在途结果返回前也显示在此）</p>
    <p v-if="upcoming.length">后续阶段：{{ upcoming.join(' → ') }}{{ upcoming.length === 3 ? ' → …' : '' }}</p>
    <p class="subtitle">基础审阅预算 {{ progress.baseline_calls }} / {{ progress.baseline_call_limit }} · 调查及复核预算 {{ progress.investigation_calls }} / {{ progress.investigation_call_limit }} 次调用，包含失败尝试。后续调查数量会动态规划。</p>
    <el-alert v-if="progress.status === 'running' && progress.idle_seconds >= 120" type="warning" :closable="false"
      :title="`已有 ${duration(progress.idle_seconds)} 未收到新的已提交进度。当前请求可能尚未返回，请结合诊断日志检查执行情况。`" />
    <section v-if="progress.issues.length" class="issues" aria-label="归并异常">
      <h5>异常汇总 · 相同原因归并展示</h5>
      <article v-for="issue in progress.issues" :key="issue.phase + issue.source + issue.error_code">
        <p><strong>{{ issue.explanation }}</strong></p>
        <p>{{ issue.count }} 个{{ issue.source === 'unit' ? '片段' : '子任务' }}<template v-if="issue.file_count"> · 涉及 {{ issue.file_count }} 个文件</template> · <code>{{ issue.error_code }}</code></p>
        <ul v-if="issue.sample_paths.length"><li v-for="path in issue.sample_paths" :key="path" class="location">{{ path }}</li></ul>
        <p v-if="issue.file_count > issue.sample_paths.length" class="subtitle">这里只列出部分文件；完整覆盖台账和片段记录保留在审计中。</p>
      </article>
    </section>
    <details @toggle="toggleDiagnostics">
      <summary>诊断日志 · 默认收起，按需查看最近记录</summary>
      <p class="subtitle">逐次调用记录用于排障，不代表审计结论；此处不包含模型原始对话。最新记录在前。</p>
      <el-button :loading="loading" @click="loadDiagnostics()">刷新最近记录</el-button>
      <ul class="event-list"><li v-for="event in diagnostics.entries" :key="event.id"><time>{{ formatTime(event.occurred_at) }}</time> {{ event.message }}<code v-if="event.error_code"> · {{ event.error_code }}</code><span v-if="event.path"> · {{ event.path }} · 第 {{ (event.unit_ordinal ?? 0) + 1 }} 片段</span></li></ul>
      <p v-if="!diagnostics.entries.length && !loading">暂无诊断记录。</p>
      <el-button v-if="diagnostics.next_before" :loading="loading" @click="loadDiagnostics(true)">更早的记录</el-button>
      <el-alert v-if="error" type="error" :title="error" :closable="false" />
    </details>
  </section>
</template>

<style scoped>
.audit-progress { margin: 18px 0; }
.headline { font-weight: 600; }
.phase-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 8px; list-style: none; padding: 0; }
.phase-list li { display: flex; flex-direction: column; gap: 6px; padding: 10px; border: 1px solid #dcdfe6; border-radius: 6px; }
.phase-list span { font-size: 12px; color: #606266; }
.phase-list .running { border-color: #409eff; background: #ecf5ff; }
.phase-list .completed { border-color: #67c23a; }
.phase-list .warning, .phase-list .paused { border-color: #e6a23c; }
.phase-list .failed, .phase-list .cancelled { border-color: #f56c6c; }
.counts { display: flex; flex-wrap: wrap; gap: 16px; }
.issues article { padding: 8px 12px; margin: 10px 0; border-left: 3px solid #e6a23c; background: #fdf6ec; overflow-wrap: anywhere; }
details { margin-top: 18px; }
summary { cursor: pointer; }
.location { overflow-wrap: anywhere; }
</style>
