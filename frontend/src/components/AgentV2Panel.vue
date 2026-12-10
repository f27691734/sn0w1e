<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, get, post } from '../api'
import type { AuditProgress } from '../agent-v2-progress'
import AgentV2Progress from './AgentV2Progress.vue'

const props = defineProps<{ runId: string; status: string }>()
const emit = defineEmits<{ updated: [] }>()
interface Task { id: string; kind: string; status: string; checkpoint_revision: number; error_code: string | null }
interface Claim { id: string; claim: { title: string; verdict: string; preconditions: string[] }; cvss: { vector: string; score: number } | null; challenge: { recommendation: string; rationale: string; counterexamples: { scenario: string; actor: string; input_or_state: string; path_condition: string; result: string; rationale: string }[] } | null }
interface Reflection { id: string; claim_ids: string[]; result: { suggestion: string; rationale: string } }
interface Report { id: string; kind: string; result_version: string; artifacts: Record<string, unknown> }
const progress = ref<AuditProgress>()
const coverage = computed(() => progress.value?.coverage)
const tasks = ref<Task[]>([])
const claims = ref<Claim[]>([])
const reflections = ref<Reflection[]>([])
const reports = ref<Report[]>([])
const error = ref('')
const busy = ref(false)
const loadingMore = ref(false)
const more = ref({ tasks: false, claims: false, reflections: false })
const expandedPages = ref({ tasks: false, claims: false, reflections: false })
let generation = 0
let refreshRequest = 0
let disposed = false
let timer: ReturnType<typeof setTimeout> | undefined
const base = () => '/agent-v2/runs/' + props.runId
const ratio = (value: number | null) => value === null ? '暂无分母' : (value * 100).toFixed(1) + '%'
async function page<T>(kind: 'tasks' | 'claims' | 'reflections'): Promise<T[]> {
  return get<T[]>(base() + '/' + kind, { limit: 20 })
}
async function refresh() {
  clearTimeout(timer)
  const stamp = generation
  const request = ++refreshRequest
  try {
    const result = await Promise.allSettled([
      get<AuditProgress>(base() + '/progress'), expandedPages.value.tasks ? Promise.resolve(tasks.value) : page<Task>('tasks'),
      expandedPages.value.claims ? Promise.resolve(claims.value) : page<Claim>('claims'),
      expandedPages.value.reflections ? Promise.resolve(reflections.value) : page<Reflection>('reflections'), get<Report[]>(base() + '/reports'),
    ] as const)
    if (disposed || stamp !== generation || request !== refreshRequest) return
    if (result[0].status === 'fulfilled') progress.value = result[0].value
    if (result[1].status === 'fulfilled' && !expandedPages.value.tasks) tasks.value = result[1].value
    if (result[2].status === 'fulfilled' && !expandedPages.value.claims) claims.value = result[2].value
    if (result[3].status === 'fulfilled' && !expandedPages.value.reflections) reflections.value = result[3].value
    if (result[4].status === 'fulfilled') reports.value = result[4].value
    for (const [index, kind] of [[1, 'tasks'], [2, 'claims'], [3, 'reflections']] as const) {
      const item = result[index]
      if (item.status === 'fulfilled' && !expandedPages.value[kind]) more.value[kind] = item.value.length === 20
    }
    const failed = result.find(item => item.status === 'rejected')
    if (failed?.status === 'rejected') error.value = errorMessage(failed.reason)
    else error.value = ''
  } catch (cause) { if (stamp === generation && !disposed) error.value = errorMessage(cause) }
  finally {
    if (!disposed && stamp === generation && request === refreshRequest && ['queued', 'running'].includes(props.status)) {
      clearTimeout(timer); timer = setTimeout(() => void refresh(), 5000)
    }
  }
}
async function loadMore(kind: 'tasks' | 'claims' | 'reflections') {
  if (loadingMore.value) return
  loadingMore.value = true
  expandedPages.value[kind] = true
  const stamp = generation
  // Pagination must not stop the independent overview refresh timer.
  refreshRequest++
  try {
    const current = kind === 'tasks' ? tasks.value : kind === 'claims' ? claims.value : reflections.value
    const result = await get<(Task | Claim | Reflection)[]>(base() + '/' + kind, {limit: 20, ...(current.length ? {after: current.at(-1)?.id} : {})})
    if (disposed || stamp !== generation) return
    more.value[kind] = result.length === 20
    if (kind === 'tasks') tasks.value = [...tasks.value, ...result as Task[]]
    if (kind === 'claims') claims.value = [...claims.value, ...result as Claim[]]
    if (kind === 'reflections') reflections.value = [...reflections.value, ...result as Reflection[]]
  } catch (cause) { if (stamp === generation && !disposed) error.value = errorMessage(cause) }
  finally {
    if (stamp === generation) loadingMore.value = false
    if (stamp === generation && !disposed && ['queued', 'running'].includes(props.status)) {
      clearTimeout(timer); timer = setTimeout(() => void refresh(), 5000)
    }
  }
}
async function resetDetails() {
  tasks.value = []; claims.value = []; reflections.value = []
  expandedPages.value = { tasks: false, claims: false, reflections: false }
  await refresh()
}
async function action(value: 'pause' | 'resume' | 'cancel' | 'reports') {
  busy.value = true; error.value = ''
  try {
    await post(base() + (value === 'reports' ? '/reports' : '/control'), value === 'reports' ? {} : { action: value })
    emit('updated'); await refresh()
  } catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false }
}
watch(() => props.runId, () => {
  generation++; clearTimeout(timer)
  progress.value = undefined; tasks.value = []; claims.value = []; reflections.value = []; reports.value = []; error.value = ''
  loadingMore.value = false
  expandedPages.value = { tasks: false, claims: false, reflections: false }
  void refresh()
}, { immediate: true })
watch(() => props.status, () => void refresh())
onBeforeUnmount(() => { disposed = true; generation++; clearTimeout(timer) })
</script>

<template>
  <section class="v2-details">
    <h4>V2 审计执行</h4>
    <div class="actions">
      <el-button v-if="['queued','running'].includes(status)" :disabled="busy" @click="action('pause')">暂停后续派发</el-button>
      <el-button v-if="status === 'paused'" :disabled="busy" @click="action('resume')">继续审计</el-button>
      <el-button v-if="['queued','running','paused'].includes(status)" :disabled="busy" @click="action('cancel')">取消审计</el-button>
      <el-button v-if="['completed','incomplete'].includes(status)" :disabled="busy" @click="action('reports')">按最新人工审核生成双报告</el-button>
    </div>
    <AgentV2Progress v-if="progress" :progress="progress" />
    <p v-if="!progress" class="subtitle">正在加载审计阶段与执行概况。</p>
    <p v-else-if="!coverage" class="subtitle">覆盖台账将在基础审阅开始后显示；前面的阶段进度见上方。</p>
    <template v-else>
      <el-alert v-if="coverage.simulation" type="warning" title="模拟流程：不计真实审计覆盖率，不证明代码安全。" :closable="false" />
      <p>资产 {{ coverage.metrics.assets }} · 范围内代码 {{ coverage.metrics.supported_in_scope }} · 已审阅 {{ coverage.metrics.reviewed_files }} · 受阻 {{ coverage.metrics.blocked_files }} · 失败 {{ coverage.metrics.failed_files }} · 待处理 {{ coverage.metrics.pending_files }}</p>
      <p>真实文件覆盖 {{ ratio(coverage.metrics.file_coverage) }} · 真实字节覆盖 {{ ratio(coverage.metrics.byte_coverage) }} · 基础检查{{ coverage.metrics.baseline_complete ? '已完成' : progress?.phase === 'baseline' && ['queued', 'running', 'paused'].includes(progress.status) ? '尚未完成' : '有缺口' }}。覆盖完成不代表没有漏洞。</p>
    </template>
    <details><summary>持久化任务与恢复进度</summary>
      <p class="subtitle">分页详细列表按需查看；上方概况持续刷新并统计全部任务。</p>
      <el-button :disabled="loadingMore" @click="resetDetails">刷新详细列表</el-button>
      <ul><li v-for="task in tasks" :key="task.id">{{ task.kind }} · {{ task.status }} · Checkpoint {{ task.checkpoint_revision }}{{ task.error_code ? ' · ' + task.error_code : '' }}</li></ul>
      <el-button v-if="more.tasks" :loading="loadingMore" @click="loadMore('tasks')">更多任务</el-button>
    </details>
    <details><summary>独立挑战复核与 CVSS 3.1</summary>
      <article v-for="item in claims" :key="item.id">
        <h5>{{ item.claim.title }} · {{ item.claim.verdict }}</h5>
        <p v-if="item.cvss">CVSS 3.1 {{ item.cvss.score }} · {{ item.cvss.vector }}</p>
        <p>攻击前提：{{ item.claim.preconditions.join('；') }}</p>
        <template v-if="item.challenge">
          <p>{{ item.challenge.recommendation }} · {{ item.challenge.rationale }}</p>
          <div v-for="(example,index) in item.challenge.counterexamples" :key="index">
            <p>反例：{{ example.scenario }} · {{ example.result }}</p>
            <p>主体 {{ example.actor }} · 输入/状态 {{ example.input_or_state }} · 路径前提 {{ example.path_condition }}</p>
            <p>{{ example.rationale }}</p>
          </div>
        </template>
        <p v-else>独立挑战尚未成功完成，不能据此排除风险。</p>
      </article>
      <el-button v-if="more.claims" :loading="loadingMore" @click="loadMore('claims')">更多调查结论</el-button>
    </details>
    <details><summary>误报反思建议，人工最终裁决</summary>
      <p v-for="item in reflections" :key="item.id">共享前提簇（{{ item.claim_ids.length }} 项）：{{ item.result.suggestion }} · {{ item.result.rationale }}</p>
      <el-button v-if="more.reflections" :loading="loadingMore" @click="loadMore('reflections')">更多反思记录</el-button>
    </details>
    <details><summary>漏洞与安全规范双报告</summary>
      <article v-for="report in reports" :key="report.id">
        <p>{{ report.kind === 'vulnerability' ? '漏洞报告' : '安全规范合规报告' }} · {{ report.result_version }}</p>
        <a v-for="format in Object.keys(report.artifacts)" :key="format" class="artifact" :href="'/api/v1' + base() + '/reports/' + report.id + '/' + format" target="_blank" rel="noopener">{{ format.toUpperCase() }}</a>
        <p v-if="!Object.keys(report.artifacts).length">等待后台生成，或检查报告任务的失败原因。</p>
      </article>
    </details>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
  </section>
</template>

<style scoped>
.v2-details { margin-top: 16px; }
details { margin: 14px 0; }
summary { cursor: pointer; }
article { margin: 12px 0; padding: 10px; border: 1px solid var(--el-border-color); border-radius: 6px; overflow-wrap: anywhere; }
.artifact { display: inline-block; margin-right: 14px; }
</style>
