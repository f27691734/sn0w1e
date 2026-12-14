<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { get, errorMessage } from '../api'

const props = defineProps<{ operationId: string; revision: number }>()
interface Entry {
  id: number
  phase: number
  kind: string
  created_at: string
  payload: Record<string, unknown>
}
interface EventPage { entries: Entry[]; next_before: number | null }
const rows = ref<Entry[]>([])
const before = ref<number | null>(null)
const next = ref<number | null>(null)
const warning = ref('')
const busy = ref(false)
const all = ref(false)
const names: Record<string, string> = {
  output_validation_failed: '输出字段校验未通过', threat_analysis_blocked: '接口评估尚未全部通过',
  format_correction_scheduled: '已安排一次格式纠正', stage_submission_rejected: '提交清单未通过校验',
  stage_submission_normalized: '提交清单格式已规范化', lease_expired: '后台任务租约已过期',
  artifact_validation_requested: '开始校验阶段文档', artifact_manifest_validated: '阶段文档已通过校验',
  artifact_format_normalized: '已规范化文档格式', output_format_normalized: '已规范化提交格式',
  profile_facts_deferred: 'Facts 无法自动补写，交由原会话修复',
  profile_facts_rendered: '已从结构化项目画像补写 Facts，等待文档校验',
  recon_synthesis_retry_requested: '已提交主会话重试', synthesis_retry_requested: '已提交主会话重试',
  trace_rotated: '更新对话留存', human_decision: '人工审核', operation_owner:'项目归属',
  model_transport: '响应计量', tool_repeated: '工具参数重复', model_retry: '模型请求重试',
  model_stream_progress: '收到模型分片', model_stream_finished: '模型传输结束',
  execution_failed: '执行失败', context_compacted: '已压缩历史上下文',
  model_call_failed: '模型调用受阻', model_attempt_reserved: '开始模型调用',
  model_turn_returned: '模型已返回', tool_returned: '工具返回', tool_requested: '调用工具',
  checkpoint_saved: '检查点已保存', context_measured: '请求预算',
  recon_task_completed: '信息收集子任务完成', recon_task_failed: '信息收集子任务失败',
  threat_task_completed: '接口评估完成', threat_task_failed: '接口评估失败',
  audit_task_completed: '代码调查任务完成', audit_task_failed: '代码调查任务失败',
  operation_created: '任务已创建', artifact_contract_rejected: '产物校验未通过',
}
const visible = computed(() => all.value ? rows.value : rows.value.filter(row => {
  if (row.kind === 'tool_returned') return !['complete','paginated'].includes(String(row.payload.status))
  return !['trace_rotated','model_stream_progress','model_stream_finished','model_transport','tool_requested','model_turn_returned','model_attempt_reserved','context_measured','checkpoint_saved'].includes(row.kind)
}))
let request = 0
let pending = false
onBeforeUnmount(() => { request++ })
async function read(cursor: number | null) {
  const current = ++request
  busy.value = true
  try {
    const page = await get<EventPage>('/security-agent/operations/'+props.operationId+'/events',
      {latest:true, before:cursor ?? undefined, limit:100})
    if (current !== request) return
    before.value = cursor
    rows.value = page.entries
    next.value = page.next_before
    warning.value = ''
  } catch (e) {
    if (current === request) warning.value = errorMessage(e)
  } finally {
    if (current === request) {
      busy.value = false
      const refresh = pending && before.value === null
      pending = false
      if (refresh) void read(null)
    }
  }
}
watch(() => props.revision, () => {
  if (before.value !== null) return
  if (busy.value) pending = true
  else void read(null)
}, {immediate:true})
</script>
<template>
  <section class="panel">
    <div class="section-head"><h2>执行事件</h2>
    <div class="actions">
      <el-button :disabled="busy" @click="read(null)">{{ before ? '回到最新' : '刷新事件' }}</el-button>
      <el-button :disabled="busy || next === null" @click="read(next)">更早的事件</el-button>
      <el-checkbox v-model="all">显示全部调用和检查点</el-checkbox>
    </div>
    </div>
    <p class="subtitle">{{ before ? '历史页已暂停跟随' : '最近一页，最新在前' }} · 当前页显示 {{ visible.length }}/{{ rows.length }} 条</p>
    <el-alert v-if="warning" type="warning" :title="warning" :closable="false" />
    <p v-if="!visible.length && rows.length">本页仅有调用记录，可勾选上方选项查看。</p>
    <div class="empty" v-if="!rows.length && !warning && !busy">尚无执行事件</div>
    <details v-for="row in visible" :key="row.id" :class="{negative:row.payload.error_code||/failed|rejected/.test(row.kind),positive:/completed|validated/.test(row.kind)}">
      <summary>
        <time>{{ new Date(row.created_at).toLocaleString() }}</time><span class="stage">阶段 {{ row.phase }}</span>
        {{ names[row.kind] || row.kind }}
        {{ row.payload.tool_id || '' }} {{ row.payload.error_code || '' }}
        <span v-if="row.kind==='output_validation_failed'"> · 主要问题 {{row.payload.primary}} 项，关联提示 {{row.payload.related}} 项</span>
        <span v-if="Number(row.payload.same_error_tasks)>1"> · 同类失败已涉及 {{row.payload.same_error_tasks}} 个任务</span>
        <span v-if="row.kind==='artifact_contract_rejected'"> · 修复 {{row.payload.repair_count}} / 3 {{row.payload.same_issues?' · 校验问题未变化':''}} {{row.payload.blocked?' · 已暂停':''}}</span>
        <span v-if="row.payload.reason || row.payload.cause"> · {{ row.payload.reason || row.payload.cause }}</span>
        <span v-if="row.kind==='model_stream_progress'"> · {{ row.payload.chunks }} 个分片 · {{ row.payload.elapsed_ms }} ms</span>
        <span v-if="row.kind==='model_stream_finished'"> · {{ row.payload.transport }} · {{ row.payload.body_complete ? '接收完整' : '未完整接收' }}</span>
        <span v-if="row.payload.completed != null"> {{ row.payload.completed }}/{{ row.payload.total }}</span>
        <span v-if="row.payload.delivery_status === 'truncated'"> · 交付已截断，执行状态 {{ row.payload.execution_status }}</span>
        <span v-if="row.payload.bytes_saved"> · 节省 {{ row.payload.bytes_saved }} B</span>
      </summary>
      <template v-if="row.kind==='output_validation_failed'">
        <p v-if="Array.isArray(row.payload.groups) && row.payload.groups.some(group => group?.type === 'assumptions_required')">推断和未知项缺少前提说明。请查看下方 assumptions 对应的字段位置。</p>
        <p v-if="Number(row.payload.omitted)>0">另有 {{row.payload.omitted}} 项未逐条展示，统计已计入。</p>
      </template>
      <p v-if="row.payload.error_code==='artifact_code_path_unverified'">引用资料无法核实输出中的文件路径。已保留校验，未接受该结果。</p>
      <p v-if="row.payload.error_code==='evidence_not_disclosed'">当前会话未收到被引用的证据。</p>
      <pre class="source-code">{{ JSON.stringify(row.payload, null, 2) }}</pre>
    </details>
  </section>
</template>
<style scoped>
details{position:relative;padding:0 0 0 20px;margin:0;overflow-wrap:anywhere;--mark:var(--primary)}
details.negative{--mark:var(--bad)}details.positive{--mark:var(--good)}
details:before{position:absolute;content:'';left:0;top:20px;width:8px;height:8px;background:var(--mark);border-radius:50%}
details:not(:last-child):after{position:absolute;content:'';left:3px;top:30px;bottom:-18px;width:1px;background:var(--border)}
summary{list-style:none;font-size:13px;padding:13px 0 12px;border-bottom:1px solid var(--border)}
summary:after{content:'＋';float:right;color:var(--muted)}
details[open] summary:after{content:'−'}
time,.stage{font-size:12px;color:var(--muted);margin-right:13px}
.stage{padding:3px 7px;background:var(--tint);border-radius:5px}
@media(max-width:600px){time{display:block;margin:0 0 5px}}
</style>
