<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, get, post } from '../api'

const props = defineProps<{ runId: string; status: string }>()
const emit = defineEmits<{ updated: [] }>()
interface Coverage { initialized: boolean; simulation: boolean; metrics: { assets: number; supported_in_scope: number; reviewed_files: number; blocked_files: number; failed_files: number; pending_files: number; simulated_files: number; file_coverage: number | null; byte_coverage: number | null; baseline_complete: boolean } }
interface Task { id: string; kind: string; status: string; checkpoint_revision: number; error_code: string | null }
interface Claim { id: string; claim: { title: string; verdict: string; preconditions: string[] }; cvss: { vector: string; score: number } | null; challenge: { recommendation: string; rationale: string; counterexamples: { scenario: string; actor: string; input_or_state: string; path_condition: string; result: string; rationale: string }[] } | null }
interface Reflection { id: string; claim_ids: string[]; result: { suggestion: string; rationale: string } }
interface Report { id: string; kind: string; result_version: string; artifacts: Record<string, unknown> }
const coverage = ref<Coverage>()
const tasks = ref<Task[]>([])
const claims = ref<Claim[]>([])
const reflections = ref<Reflection[]>([])
const reports = ref<Report[]>([])
const error = ref('')
const busy = ref(false)
const more = ref({ tasks: false, claims: false, reflections: false })
let generation = 0
let disposed = false
let timer: ReturnType<typeof setTimeout> | undefined
const base = () => '/agent-v2/runs/' + props.runId
const ratio = (value: number | null) => value === null ? '暂无分母' : (value * 100).toFixed(1) + '%'
async function page<T extends {id:string}>(kind: 'tasks' | 'claims' | 'reflections', current: T[], append = false): Promise<T[]> {
  const result = await get<T[]>(base() + '/' + kind, { limit: 20, ...(append && current.length ? {after: current.at(-1)?.id} : {}) })
  more.value[kind] = result.length === 20
  return append ? [...current, ...result] : result
}
async function refresh() {
  clearTimeout(timer)
  const stamp = generation
  try {
    const result = await Promise.allSettled([
      get<Coverage>(base() + '/coverage'), page<Task>('tasks', []), page<Claim>('claims', []),
      page<Reflection>('reflections', []), get<Report[]>(base() + '/reports'),
    ] as const)
    if (disposed || stamp !== generation) return
    // Coverage legitimately is not ready during Recon/Threat Model.
    if (result[0].status === 'fulfilled') coverage.value = result[0].value
    if (result[1].status === 'fulfilled') tasks.value = result[1].value
    if (result[2].status === 'fulfilled') claims.value = result[2].value
    if (result[3].status === 'fulfilled') reflections.value = result[3].value
    if (result[4].status === 'fulfilled') reports.value = result[4].value
    const failed = result.slice(1).find(item => item.status === 'rejected')
    if (failed?.status === 'rejected') error.value = errorMessage(failed.reason)
  } catch (cause) { if (stamp === generation && !disposed) error.value = errorMessage(cause) }
  finally { if (!disposed && stamp === generation && ['queued', 'running'].includes(props.status)) timer = setTimeout(() => void refresh(), 5000) }
}
async function loadMore(kind: 'tasks' | 'claims' | 'reflections') {
  clearTimeout(timer)
  try {
    if (kind === 'tasks') tasks.value = await page<Task>(kind, tasks.value, true)
    if (kind === 'claims') claims.value = await page<Claim>(kind, claims.value, true)
    if (kind === 'reflections') reflections.value = await page<Reflection>(kind, reflections.value, true)
  } catch (cause) { error.value = errorMessage(cause) }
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
  coverage.value = undefined; tasks.value = []; claims.value = []; reflections.value = []; reports.value = []; error.value = ''
  void refresh()
}, { immediate: true })
watch(() => props.status, () => void refresh())
onBeforeUnmount(() => { disposed = true; generation++; clearTimeout(timer) })
</script>

<template>
  <section class="v2-details">
    <h4>V2 覆盖与复核</h4>
    <div class="actions">
      <el-button v-if="['queued','running'].includes(status)" :disabled="busy" @click="action('pause')">暂停后续派发</el-button>
      <el-button v-if="status === 'paused'" :disabled="busy" @click="action('resume')">继续审计</el-button>
      <el-button v-if="['queued','running','paused'].includes(status)" :disabled="busy" @click="action('cancel')">取消审计</el-button>
      <el-button v-if="['completed','incomplete'].includes(status)" :disabled="busy" @click="action('reports')">按最新人工审核生成双报告</el-button>
    </div>
    <p v-if="!coverage" class="subtitle">正在收集项目信息或建立 Threat Model，覆盖台账尚未准备好。</p>
    <template v-else>
      <el-alert v-if="coverage.simulation" type="warning" title="模拟流程：不计真实审计覆盖率，不证明代码安全。" :closable="false" />
      <p>资产 {{ coverage.metrics.assets }} · 范围内代码 {{ coverage.metrics.supported_in_scope }} · 已审阅 {{ coverage.metrics.reviewed_files }} · 受阻 {{ coverage.metrics.blocked_files }} · 失败 {{ coverage.metrics.failed_files }} · 待处理 {{ coverage.metrics.pending_files }}</p>
      <p>真实文件覆盖 {{ ratio(coverage.metrics.file_coverage) }} · 真实字节覆盖 {{ ratio(coverage.metrics.byte_coverage) }} · 基础检查{{ coverage.metrics.baseline_complete ? '已完成' : '有缺口' }}。覆盖完成不代表没有漏洞。</p>
    </template>
    <details><summary>持久化任务与恢复进度</summary>
      <ul><li v-for="task in tasks" :key="task.id">{{ task.kind }} · {{ task.status }} · Checkpoint {{ task.checkpoint_revision }}{{ task.error_code ? ' · ' + task.error_code : '' }}</li></ul>
      <el-button v-if="more.tasks" @click="loadMore('tasks')">更多任务</el-button>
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
      <el-button v-if="more.claims" @click="loadMore('claims')">更多调查结论</el-button>
    </details>
    <details><summary>误报反思建议，人工最终裁决</summary>
      <p v-for="item in reflections" :key="item.id">共享前提簇（{{ item.claim_ids.length }} 项）：{{ item.result.suggestion }} · {{ item.result.rationale }}</p>
      <el-button v-if="more.reflections" @click="loadMore('reflections')">更多反思记录</el-button>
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
