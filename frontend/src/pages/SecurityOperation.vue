<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import OperationEvents from '../components/OperationEvents.vue'
import OperationTasks from '../components/OperationTasks.vue'
import ModelTraceViewer from '../components/ModelTraceViewer.vue'
import { access, errorMessage, get, post } from '../api'
import { modelFailureHint, operationError } from '../operation-diagnostics'
import { operationLabels, type Operation } from '../security-agent-api'
import AgentReport from '../components/AgentReport.vue'
import ArtifactReader from '../components/ArtifactReader.vue'
import OperationMetrics from '../components/OperationMetrics.vue'
const id = String(useRoute().params.id)
const writable = access.role!=='reader'
interface ContextUsage {
  protocol:string; message_bytes:number; definition_bytes:number; envelope_bytes:number
  total_bytes:number; budget_bytes:number; remaining_bytes:number
}
interface Activity { kind:string; created_at:string; elapsed_ms?:number; chunks?:number; content_chars?:number; tool_calls?:number }
const detail = ref<{coverage_ready?:boolean;activity?:Activity;context_usage?:ContextUsage;profile_saved?:boolean;can_retry_synthesis?:boolean;submission_failure?:{issues:{field:string;type:string}[]}|null; model_failure?:Record<string,unknown>|null; state:Operation; recon_tasks:{total:number;complete:number;failed:number}; threat_tasks:{total:number;complete:number;failed:number}; work:{status:string;artifact_errors:{path:string;code:string;section?:string|null}[];recoveries?:number}}>()
const artifacts = ref<Array<{id:string;path:string;status:string}>>([])
const revision = ref(0)
const tasksRevision = ref(0)
const tasksPhase = ref(0)
const dispatchNotice = ref('')
const resourceError = ref('')
let generation = 0

const error = ref('')
const traceOpen = ref(false)

interface AuditSummary { summary:{ unknown_checks:number;unresolved_paths:number;assets:number;code_files:number;files_reviewed:number;files_failed:number;reviewed_bytes:number;code_bytes:number;tasks:number;tasks_complete:number;tasks_failed:number;investigations:number;investigations_complete:number;candidates:number;phase_completed:boolean;simulation:boolean } }
const audit = ref<AuditSummary>()
const candidateContent = ref('')
const candidateDetail = ref<{ draft:{evidence_ids:string[];title:string;summary:string;security_impact:string;remediation:string;parameter_propagation:string;assumptions:string[];unknowns:string[]}; code_excerpt:string;cvss_vector:string|null;cvss_score:number|null;classification_notes:string[] }>()
interface ReconFailure { session_id:string; status:string; task_id:string; category:string; first:number; end:number; error_code:string|null; validation_errors:Array<{path:string;type:string}>; repair_attempts?:number; model_attempts:number }
const reconFailures = ref<ReconFailure[]>([])
const reconCursor = ref(0)
const reconNext = ref<number|null>(null)
const reconRetrying = ref<string|null>(null)
const retryNotice = ref('')
const failureLabels:Record<string,string> = { recon_source_not_disclosed:'模型引用了未经完整读取的来源',recon_source_not_authorized:'模型引用了未授权来源',recon_task_source_scope_invalid:'模型引用了其他子任务的来源',recon_task_output_invalid:'模型输出未通过结构校验',recon_task_scope_invalid:'模型输出的任务身份不匹配',model_request_failed:'模型请求失败或超时' }
async function loadReconFailures(cursor=0) {
  try {
    const data=await get<{items:ReconFailure[];next_cursor:number|null}>('/security-agent/operations/'+id+'/phase-1/tasks',{status:'failed',cursor,limit:20})
    if(disposed)return
    if(!data.items.length && cursor>0){await loadReconFailures(0);return}
    reconFailures.value=data.items.filter(task=>task.status==='failed');reconCursor.value=cursor;reconNext.value=data.next_cursor
  } catch(cause){ if(!disposed)error.value=errorMessage(cause) }
}
async function retryRecon(taskId:string) {
  if(reconRetrying.value)return
  reconRetrying.value=taskId;retryNotice.value=''
  try {
    const reply=await post<{dispatched:boolean}>('/security-agent/operations/'+id+'/phase-1/tasks/'+taskId+'/retry',{})
    if(disposed)return
    retryNotice.value=reply.dispatched ? '已提交该子任务重试；已成功结果保持不变。完成后会自动检查阶段门禁。' : '重试已保存，队列派发暂未成功，请检查 Worker 与 Redis。'
    await load();await loadReconFailures(reconCursor.value)
  } catch(cause){ if(!disposed)error.value=errorMessage(cause) }
  finally{reconRetrying.value=null}
}
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false
async function load() {
  clearTimeout(timer)
  const ticket = ++generation
  const active = () => !disposed && ticket === generation
  const prefix = '/security-agent/operations/'+id
  try {
    const data = await get<NonNullable<typeof detail.value>>(prefix)
    if (!active()) return
    detail.value = data
    if(data.state.status!=='queued' && data.activity?.kind==='model_attempt_reserved')dispatchNotice.value=''
    revision.value++
    error.value = ''
    const [files, summary] = await Promise.allSettled([
      get<{entries:typeof artifacts.value}>(prefix+'/artifacts',{latest:true,limit:100}),
      data.state.phase === 3 && data.coverage_ready!==false ? get<AuditSummary>(prefix+'/phase-3') : Promise.resolve(undefined),
    ])
    if (!active()) return
    const warnings: string[] = []
    if (files.status === 'fulfilled') artifacts.value=files.value.entries.sort((a,b)=>a.path.localeCompare(b.path))
    else warnings.push('产物列表未刷新。'+errorMessage(files.reason))
    if (summary.status === 'fulfilled') audit.value=summary.value
    else warnings.push('覆盖台账尚未就绪或读取失败。'+errorMessage(summary.reason))
    resourceError.value = warnings.join(' ')
    if (data.state.phase===1 && data.state.error_code==='recon_tasks_incomplete') await loadReconFailures(reconCursor.value)
    const state=data.state
    if (active() && (['queued','running'].includes(state.status) ||
        (['phase_1_completed','phase_2_completed'].includes(state.status) && state.request.execution_kind==='full_audit') ||
        (state.status==='phase_1_completed' && state.request.execution_kind==='threat_surface'))) {
      timer=setTimeout(() => void load(),2500)
    }
  } catch (cause) {
    if (!active()) return
    error.value=errorMessage(cause)
    timer=setTimeout(() => void load(),5000)
  }
}
const retryingSynthesis = ref(false)
async function retrySynthesis() {
  retryingSynthesis.value=true
  try {
    const reply=await post<{dispatched:boolean}>('/security-agent/operations/'+id+'/retry-synthesis',{})
    dispatchNotice.value=reply.dispatched ? '' : '重试已保存，队列派发暂未成功，请检查 Worker 与 Redis。'
    await load()
  }
  catch(cause){error.value=errorMessage(cause)}
  finally{retryingSynthesis.value=false}
}
async function submitAction(path:string) {
  const result=await post<{dispatched:boolean}>('/security-agent/operations/'+id+path,{})
  dispatchNotice.value=result.dispatched?'':'操作已保存，队列派发暂未成功，请检查 Worker 与 Redis。'
  await load()
}
async function startPhase3() {
  try { await submitAction('/phase-3') }
  catch(cause) { error.value=errorMessage(cause) }
}
const evidenceContent = ref('')
const selectedId = ref('')
let evidenceTicket=0
async function readCandidate(candidateId:string) {
  const ticket=++evidenceTicket
  evidenceContent.value=''
  selectedId.value=''
  try {
    const data=await get<NonNullable<typeof candidateDetail.value>>('/security-agent/operations/'+id+'/phase-3/candidates/'+candidateId)
    if(ticket!==evidenceTicket)return
    candidateDetail.value=data
    selectedId.value=candidateId
    candidateContent.value=JSON.stringify(data,null,2)
    await nextTick()
    document.getElementById('record')?.scrollIntoView({block:'start'})
  } catch(cause){if(ticket===evidenceTicket)error.value=errorMessage(cause)}
}
async function readEvidence(evidence:string){
  const ticket=++evidenceTicket
  try{
    const data=await get('/security-agent/operations/'+id+'/phase-3/evidence/'+evidence)
    if(ticket===evidenceTicket)evidenceContent.value=JSON.stringify(data,null,2)
  }catch(e){if(ticket===evidenceTicket)evidenceContent.value=errorMessage(e)}
}
function showTasks(phase:number) {
  tasksPhase.value=phase
  tasksRevision.value++
}
async function retryAuditTask(taskId:string) {
  try { await submitAction('/phase-3/tasks/'+taskId+'/retry');showTasks(3) }
  catch(cause) { error.value=errorMessage(cause) }
}
async function finalizeGaps() {
  try { await submitAction('/phase-3/finalize-with-gaps') }
  catch(cause) { error.value=errorMessage(cause) }
}
async function startPhase2() {
  try { await submitAction('/phase-2') }
  catch(cause) { error.value=errorMessage(cause) }
}
async function retryTask(taskId:string) {
  try { await submitAction('/phase-2/tasks/'+taskId+'/retry'); showTasks(2) }
  catch(cause) { error.value=errorMessage(cause) }
}
async function control(action:string) {
  try { await post('/security-agent/operations/'+id+'/control',{action}); await load() }
  catch(cause) { error.value=errorMessage(cause) }
}
onMounted(load)
onBeforeUnmount(() => { disposed=true; clearTimeout(timer) })
</script>
<template>
  <RouterLink to="/scans">← 返回任务</RouterLink>
  <header class="page-header"><div><h1>AI 分析 · {{ detail?.state.phase === 3 ? '代码调查' : detail?.state.phase === 2 ? '威胁面分析' : '信息收集' }}</h1><p class="location">{{ id }}</p></div><el-button @click="load">刷新</el-button></header>
  <el-alert v-if="error" :title="error" type="error" :closable="false" />
  <el-alert v-if="dispatchNotice" :title="dispatchNotice" type="warning" :closable="false" />
  <el-alert v-if="resourceError" :title="resourceError" type="warning" :closable="false" />
  <section v-if="detail" class="panel">
    <h2>{{ operationLabels[detail.state.status] || detail.state.status }}</h2>
    <p>模型 {{ detail.state.identity.model }} · {{ detail.state.identity.simulation ? '模拟模式' : '真实模型' }}</p>
    <p v-if="detail.work.recoveries" class="subtitle">后台任务租约过期 {{ detail.work.recoveries }} 次，已消耗的预算保留。</p>
    <div v-if="detail.activity && detail.state.status==='running'" class="subtitle" aria-live="polite">
      最近进展 {{ new Date(detail.activity.created_at).toLocaleTimeString() }} ·
      <template v-if="detail.activity.kind==='model_stream_progress'">
        模型正在返回数据 · 已收到 {{ detail.activity.chunks }} 个分片 · 正文 {{ detail.activity.content_chars }} 字符 · 工具请求 {{ detail.activity.tool_calls }} 个 · 已用 {{ Math.round((detail.activity.elapsed_ms || 0)/1000) }} 秒
      </template>
      <template v-else-if="detail.activity.kind==='model_attempt_reserved'">已预留模型调用，等待响应</template>
      <template v-else-if="detail.activity.kind==='checkpoint_saved'">本轮检查点已保存</template>
      <template v-else>处理中</template>
    </div>
    <p v-if="detail.state.phase===1">信息收集任务 {{ detail.recon_tasks.complete }}/{{ detail.recon_tasks.total }} · 失败 {{ detail.recon_tasks.failed }}</p>
    <p v-if="detail.state.phase===1 && detail.recon_tasks.total>0 && detail.recon_tasks.complete===detail.recon_tasks.total && detail.state.status!=='phase_1_completed'">子任务已全部通过。{{ detail.profile_saved ? '项目画像已保存，阶段完成还需通过文档校验。' : '阶段完成还需保存项目画像并校验五份产物。' }}</p>
    <p v-if="[1,2,3].includes(detail.state.phase)">本阶段已生成 {{ artifacts.filter(f=>f.path.startsWith('stages/phase-'+detail?.state.phase+'/')).length }}/5 份文档，已校验 {{ artifacts.filter(f=>f.path.startsWith('stages/phase-'+detail?.state.phase+'/') && f.status==='validated').length }} 份</p>
    <p v-if="detail.state.phase===1">项目画像 {{ detail.profile_saved ? '已保存' : '尚未保存' }}</p>
    <details v-if="detail.context_usage" :open="detail.state.error_code==='model_context_budget_exhausted'">
      <summary>最近一次请求预算 · {{ detail.context_usage.total_bytes.toLocaleString() }} / {{ detail.context_usage.budget_bytes.toLocaleString() }} B</summary>
      <p>{{ detail.context_usage.protocol }} · 消息 {{ detail.context_usage.message_bytes }} B · 工具定义 {{ detail.context_usage.definition_bytes }} B · 协议封装 {{ detail.context_usage.envelope_bytes }} B</p>
      <p v-if="detail.context_usage.remaining_bytes < 0">超出 {{ -detail.context_usage.remaining_bytes }} B，请求在发送前被拒绝。延长网络超时无法解除此限制。</p>
    </details>
    <div v-if="detail.state.error_code==='stage_submission_invalid'" role="alert">
      <p>阶段提交清单格式或任务标识校验失败，尚未进入本次文档校验。已保存的草稿仍可查看。</p>
      <p v-for="(issue,i) in detail.submission_failure?.issues" :key="i">{{ issue.field }} · {{ issue.type }}</p>
    </div>
    <p v-if="detail.model_failure && detail.state.error_code!=='model_context_budget_exhausted'" role="alert">
      {{ modelFailureHint(detail.model_failure) }}
    </p>
    <details v-if="detail.model_failure"><summary>最近模型调用诊断（不含响应正文）</summary><pre>{{ JSON.stringify(detail.model_failure,null,2) }}</pre></details>
    <p v-if="detail.state.phase===2">接口评估任务 {{ detail.threat_tasks.complete }}/{{ detail.threat_tasks.total }} · 失败 {{ detail.threat_tasks.failed }}</p>
    <p v-if="detail.state.phase===3 && detail.coverage_ready===false && detail.state.status==='running'">正在准备代码审阅台账，完成后自动加载。</p>
    <div v-if="detail.state.phase===3 && audit">
      <p>基础审阅 {{ audit.summary.files_reviewed }}/{{ audit.summary.code_files }} 个代码文件 · 失败文件 {{ audit.summary.files_failed }} · 实际字节 {{ audit.summary.reviewed_bytes }}/{{ audit.summary.code_bytes }}</p>
      <el-progress :percentage="audit.summary.code_bytes ? Math.floor(audit.summary.reviewed_bytes/audit.summary.code_bytes*100) : 0" />
      <p>基础检查未知 {{ audit.summary.unknown_checks }} 项 · 未解析路径 {{ audit.summary.unresolved_paths }} 条</p>
      <p>主动调查 {{ audit.summary.investigations_complete }}/{{ audit.summary.investigations }} · 全部任务 {{ audit.summary.tasks_complete }}/{{ audit.summary.tasks }} · 失败任务 {{ audit.summary.tasks_failed }} · 待复核候选 {{ audit.summary.candidates }}</p>
    </div>
    <p v-if="detail.state.phase===2 && detail.threat_tasks.complete===detail.threat_tasks.total && detail.threat_tasks.total>0 && detail.state.status!=='phase_2_completed'">接口子任务已全部通过。阶段完成还需汇总威胁模型并校验产物。</p>
    <p class="subtitle">信息收集 → 威胁面分析 → 代码调查。候选、未解析路径和覆盖缺口分别保留；覆盖完成不代表没有漏洞，最终裁决属于人工。</p>
    <el-alert v-if="detail.state.error_code" :title="operationError(detail.state.error_code)" type="warning" :closable="false" />
    <div v-if="detail.state.error_code==='artifact_contract_failed'">
      <p v-for="issue in detail.work.artifact_errors.filter(item => item.code==='artifact_section_missing')" :key="issue.path + issue.section">
        上次校验在 <code>{{ issue.path }}</code> 中未识别到二级标题 <code>## {{ issue.section }}</code>。
      </p>
      <p v-if="detail.work.artifact_errors.some(item => item.code==='artifact_reference_syntax_invalid')">来源引用的 Markdown 格式有误。展开产物校验错误可查看受影响的文件。</p>
      <p v-if="detail.work.artifact_errors.some(item => item.code==='repeated_tool_budget_exhausted')">相同工具请求超过次数限制，文档修复已暂停。可在执行事件中查看重复调用的工具。</p>
    </div>
    <div class="actions">
      <el-button v-if="writable && detail.can_retry_synthesis" :loading="retryingSynthesis" @click="retrySynthesis">{{ detail.state.error_code==='stage_submission_invalid' ? '重试阶段提交（保留草稿和子任务）' : '重试主汇总调用（保留子任务）' }}</el-button>
      <el-button v-if="writable && detail.state.status==='phase_2_completed'" @click="startPhase3">继续代码调查</el-button>
      <a href="#report">审核与报告</a>
      <a href="#artifacts">阶段产物</a>
      <el-button v-if="detail.state.phase===3 && detail.coverage_ready!==false" @click="showTasks(3)">查看调查任务</el-button>
      <el-button v-if="writable && detail.state.error_code==='audit_tasks_incomplete'" @click="finalizeGaps">保留失败并生成缺口产物</el-button>
      <el-button v-if="writable && detail.state.status==='phase_1_completed'" @click="startPhase2">继续威胁面分析</el-button>
      <el-button v-if="detail.state.phase===2" @click="showTasks(2)">查看接口任务</el-button>
      <el-button v-if="writable && ['queued','running'].includes(detail.state.status)" @click="control('pause')">暂停</el-button>
      <el-button v-if="writable && detail.state.status==='paused' && detail.work.status!=='paused' && !['recon_tasks_incomplete','threat_tasks_incomplete','audit_tasks_incomplete','artifact_contract_failed'].includes(detail.state.error_code || '')" @click="control('resume')">继续</el-button>
      <el-button v-if="writable && ['queued','running','paused'].includes(detail.state.status)" @click="control('cancel')">取消</el-button>
      <el-button v-if="access.trace && detail.state.request.policy.trace_enabled" @click="traceOpen = !traceOpen" :aria-expanded="traceOpen">{{ traceOpen ? '收起模型对话' : '查看模型对话' }}</el-button>
    </div>
    <details v-if="detail.work.artifact_errors.length"><summary>产物校验错误</summary><pre>{{ JSON.stringify(detail.work.artifact_errors,null,2) }}</pre></details>
  </section>
  <section v-if="detail?.state.phase===1 && (detail.state.error_code==='recon_tasks_incomplete' || retryNotice)" class="panel" aria-label="信息收集失败恢复">
    <h2>信息收集 · 失败子任务恢复</h2>
    <p>已保留 {{ detail.recon_tasks.complete }} 个成功结果；{{ detail.recon_tasks.failed }} 个失败子任务需要修正后重试。阶段门禁通过后才会继续威胁面分析。</p>
    <el-alert v-if="retryNotice" :title="retryNotice" type="info" :closable="false" />
    <el-button @click="loadReconFailures(reconCursor)">刷新失败详情</el-button>
    <article v-for="task in reconFailures" :key="task.task_id" class="flow-evidence">
      <h3>{{ failureLabels[task.error_code || ''] || '子任务执行失败' }}</h3>
      <p class="location">{{ task.task_id }} · {{ task.category }} · 子会话 {{ task.session_id }} · 元数据区间 [{{ task.first }}, {{ task.end }})</p>
      <p>错误码：{{ task.error_code }} · 模型调用 {{ task.model_attempts }} · 引用修正 {{ task.repair_attempts || 0 }}/2</p>
      <p v-for="(issue,index) in task.validation_errors || []" :key="index">校验字段 {{ issue.path }}：{{ issue.type }}</p>
      <p v-if="!task.validation_errors?.length">该记录没有字段级诊断，可通过模型对话检查引用和响应。</p>
      <el-button type="primary" :disabled="!writable || !!reconRetrying || detail.state.status!=='paused'" @click="retryRecon(task.task_id)">重试该子任务</el-button>
    </article>
    <div class="actions"><el-button :disabled="reconCursor===0" @click="loadReconFailures(reconCursor-20)">上一页失败任务</el-button><el-button :disabled="reconNext===null" @click="reconNext!==null && loadReconFailures(reconNext)">下一页失败任务</el-button></div>
  </section>
  <OperationTasks v-if="detail && tasksPhase === detail.state.phase" :key="tasksPhase"
    :phase="tasksPhase" :operation-id="id" :reload="tasksRevision"
    :can-retry="writable && detail.state.error_code===(tasksPhase===2 ? 'threat_tasks_incomplete' : 'audit_tasks_incomplete')"
    @retry="tasksPhase===2 ? retryTask($event) : retryAuditTask($event)" />
  <ModelTraceViewer v-if="traceOpen" :key="id" :operation-id="id" @close="traceOpen = false" />
  <AgentReport v-if="detail" :id="id" :status="detail.state.status" @select="readCandidate" />
  <section v-if="selectedId" id="record">
    <article v-if="candidateDetail" class="panel"><el-button @click="selectedId='';candidateDetail=undefined; evidenceTicket++">收起证据</el-button>
      <h2>{{ candidateDetail.draft.title }}</h2><p>{{ candidateDetail.draft.summary }}</p>
      <h3>问题代码（程序核验）</h3><pre class="source-code">{{ candidateDetail.code_excerpt }}</pre>
      <h3>参数传播</h3><p>{{ candidateDetail.draft.parameter_propagation }}</p>
      <h3>安全影响</h3><p>{{ candidateDetail.draft.security_impact }}</p><h3>修复建议</h3><p>{{ candidateDetail.draft.remediation }}</p>
      <p v-if="candidateDetail.cvss_vector">CVSS 3.1：{{ candidateDetail.cvss_score }} · {{ candidateDetail.cvss_vector }}</p>
      <h3>假设与未知项</h3><p v-for="(item,index) in [...candidateDetail.draft.assumptions,...candidateDetail.draft.unknowns,...candidateDetail.classification_notes]" :key="index">{{ item }}</p>
      <div class="actions"><el-button v-for="(e,i) in candidateDetail.draft.evidence_ids" :key="e" @click="readEvidence(e)">证据 {{ i+1 }}</el-button></div>
      <pre v-if="evidenceContent" class="source-code">{{ evidenceContent }}</pre>
      <details><summary>完整候选与证据引用</summary><pre class="source-code">{{ candidateContent }}</pre></details>
    </article>
  </section>
  <OperationMetrics v-if="detail" :id="id" :status="detail.state.status" />
  <ArtifactReader :id="id" :files="artifacts"/>
  <OperationEvents :operation-id="id" :revision="revision" />
</template>
