<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, formatTime, get, post, severityLabels, type ScanEvent } from '../api'
import { agentStatusLabels, verdictLabels, type AgentAssessment, type AgentRun } from '../agent-api'
import AgentTracePanel from './AgentTracePanel.vue'
import AgentV2Panel from './AgentV2Panel.vue'

const props = defineProps<{ jobId: string; ready: boolean; findingId?: string }>()
const config = ref<{ provider: string; model: string; configured: boolean; mock: boolean; engine_version?: string }>()
const runs = ref<AgentRun[]>([])
const selected = ref<AgentRun>()
const assessments = ref<AgentAssessment[]>([])
const events = ref<ScanEvent[]>([])
const mode = ref('both')
const maxCandidates = ref(8)
const contextBudget = ref(24000)
const traceEnabled = ref(false)
const busy = ref(false)
const error = ref('')
let timer: ReturnType<typeof setTimeout> | undefined
let generation = 0
let disposed = false

async function inspect(run: AgentRun) {
  const stamp = ++generation
  selected.value = run
  error.value = ''
  try {
    const [result, logs] = await Promise.all([
      run.engine_version === 'v2' ? Promise.resolve([] as AgentAssessment[]) : get<AgentAssessment[]>('/agent-runs/' + run.id + '/assessments'),
      run.engine_version === 'v2' ? Promise.resolve([] as ScanEvent[]) : get<ScanEvent[]>('/agent-runs/' + run.id + '/events'),
    ])
    if (stamp !== generation) return
    assessments.value = result
    events.value = logs
  } catch (cause) {
    if (stamp === generation) error.value = errorMessage(cause)
  }
}

async function refresh() {
  if (disposed) return
  clearTimeout(timer)
  try {
    if (props.findingId) {
      assessments.value = await get<AgentAssessment[]>('/findings/' + props.findingId + '/analyses')
      return
    }
    runs.value = await get<AgentRun[]>('/scans/' + props.jobId + '/agent-runs')
    const current = runs.value.find(run => run.id === selected.value?.id) ?? runs.value[0]
    if (current) await inspect(current)
    if (!disposed && runs.value.some(run => ['queued', 'running'].includes(run.status))) timer = setTimeout(() => void refresh(), 2000)
  } catch (cause) {
    error.value = errorMessage(cause)
    if (!disposed && !props.findingId) timer = setTimeout(() => void refresh(), 5000)
  }
}

async function start() {
  busy.value = true
  error.value = ''
  try {
    const run = await post<AgentRun>('/scans/' + props.jobId + '/agent-runs', {
      mode: mode.value, max_candidates: maxCandidates.value, context_budget: contextBudget.value,
      trace_enabled: traceEnabled.value,
    })
    selected.value = run
    await refresh()
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    busy.value = false
  }
}

watch(() => [props.jobId, props.findingId], async () => {
  try {
    config.value = await get('/agent/config')
    if (config.value?.engine_version === 'v2') {
      mode.value = 'both'
      contextBudget.value = Math.max(32000, contextBudget.value)
    }
    await refresh()
  } catch (cause) {
    error.value = errorMessage(cause)
  }
}, { immediate: true })
onBeforeUnmount(() => { disposed = true; generation++; clearTimeout(timer) })
</script>

<template>
  <section id="ai-audit" class="panel">
    <h2>AI 审计</h2>
    <template v-if="!findingId">
      <p v-if="config" class="subtitle">模型 {{ config.model || '待配置' }} · {{ config.mock ? 'Mock 工作流演示' : 'OpenAI 兼容接口' }}</p>
      <el-alert v-if="config && !config.configured" title="请在部署环境中配置模型基础地址和模型名。" type="warning" :closable="false" />
      <p class="subtitle">{{ config?.engine_version === 'v2' ? 'V2：全量基础审计与项目级主动调查，包含独立挑战和误报反思；最终裁决由人工完成。' : '调查本次静态扫描的规范发现与数据流候选，结果供人工复核。' }}</p>
      <form class="controls" @submit.prevent="start">
        <el-select v-model="mode" aria-label="AI 审计范围" :disabled="config?.engine_version === 'v2'">
          <el-option value="both" label="全部已启用流程" />
          <el-option value="standards" label="安全规范审计" />
          <el-option value="discovery" label="漏洞候选调查" />
        </el-select>
        <template v-if="config?.engine_version !== 'v2'">
          <label :for="'ai-candidates-' + jobId">候选上限</label>
          <input :id="'ai-candidates-' + jobId" v-model.number="maxCandidates" type="number" min="1" max="20" class="context-budget">
        </template>
        <label :for="'ai-budget-' + jobId">上下文预算</label>
        <input :id="'ai-budget-' + jobId" v-model.number="contextBudget" type="number" min="4096" max="64000" class="context-budget">
        <el-switch v-model="traceEnabled" aria-label="记录完整对话" active-text="记录完整对话" />
        <el-button type="primary" native-type="submit" :loading="busy" :disabled="!ready || !config?.configured || runs.some(run => ['queued', 'running'].includes(run.status))">启动 AI 审计</el-button>
      </form>
      <p class="subtitle">完整对话默认不记录；开启后仅对新任务生效，记录会包含代码片段。</p>
      <el-table :data="runs" empty-text="暂无 AI 审计记录">
        <el-table-column label="审计任务" min-width="200"><template #default="{ row }"><el-button link type="primary" @click="inspect(row)">{{ formatTime(row.created_at) }}</el-button></template></el-table-column>
        <el-table-column label="模型" min-width="180"><template #default="{ row }">{{ row.provider }} · {{ row.model }}</template></el-table-column>
        <el-table-column label="状态" min-width="110"><template #default="{ row }">{{ agentStatusLabels[row.status] ?? row.status }}</template></el-table-column>
      </el-table>
      <template v-if="selected">
        <h3>{{ agentStatusLabels[selected.status] }} · {{ selected.provider }} / {{ selected.model }}</h3>
        <p class="subtitle">模型调用 {{ selected.model_calls }} · 工具调用 {{ selected.tool_calls }}</p>
        <p v-if="selected.report_model_calls" class="subtitle">其中 {{ selected.report_model_calls }} 次为已提交的报告中文转换调用。</p>
        <p v-if="selected.summary && selected.engine_version !== 'v2'">{{ selected.summary }}</p>
        <el-alert v-if="selected.error" class="error" :title="selected.error" type="error" :closable="false" />
        <el-alert v-for="warning in selected.warnings" :key="warning" class="error" :title="warning" type="warning" :closable="false" />
        <details v-if="selected.engine_version !== 'v2'"><summary>查看 Agent 工具日志</summary><ul class="event-list"><li v-for="event in events" :key="event.id">{{ formatTime(event.created_at) }} {{ event.message }}</li></ul></details>
        <AgentV2Panel v-if="selected.engine_version === 'v2'" :run-id="selected.id" :status="selected.status" @updated="refresh" />
        <AgentTracePanel :run-id="selected.id" :enabled="selected.trace_enabled" :status="selected.status" />
      </template>
    </template>
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
    <p v-if="!assessments.length && (findingId || selected?.engine_version !== 'v2')" class="subtitle">暂无分析结果。</p>
    <article v-for="item in assessments" :key="item.id" class="flow-evidence">
      <div class="actions"><strong>{{ verdictLabels[item.verdict] }}</strong><el-tag>{{ severityLabels[item.severity] }}</el-tag><span>模型置信度 {{ Math.round(item.confidence * 100) }}%</span></div>
      <p>{{ item.rationale }}</p><p>建议 {{ item.recommendation }}</p>
      <p class="subtitle">{{ item.evidence_complete ? '程序证据已关联，仍需人工验证。' : '程序证据尚不完整，需要补充核实。' }}</p>
      <RouterLink v-if="item.finding_id && !findingId" :to="'/findings/' + item.finding_id">查看发现与人工审核</RouterLink>
      <details><summary>查看程序绑定证据</summary><div v-for="evidence in item.evidence" :key="evidence.id"><p class="location">{{ evidence.role }} · {{ evidence.file_path }}:{{ evidence.line }}</p><pre class="code">{{ evidence.snippet }}</pre></div></details>
    </article>
    <RouterLink v-if="findingId" :to="'/scans/' + jobId + '#ai-audit'">查看所属任务的 AI 审计记录与模型模式</RouterLink>
  </section>
</template>
