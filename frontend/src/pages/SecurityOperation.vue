<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { errorMessage, get, post } from '../api'
import { operationLabels, type Operation } from '../security-agent-api'
const id = String(useRoute().params.id)
const detail = ref<{state:Operation; recon_tasks:{total:number;complete:number;failed:number}; threat_tasks:{total:number;complete:number;failed:number}; work:{artifact_errors:unknown[]}}>()
const artifacts = ref<Array<{id:string;path:string;status:string}>>([])
const events = ref<Array<{id:number;kind:string;payload:unknown}>>([])
const content = ref('')
const error = ref('')
const trace = ref('')
const threatModel = ref('')
const tasks = ref<Array<{id:string;status:string;error_code?:string}>>([])
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false
async function load() {
  clearTimeout(timer)
  try {
    const [data, files, logs] = await Promise.all([
      get<typeof detail.value>('/security-agent/operations/'+id),
      get<{entries:typeof artifacts.value}>('/security-agent/operations/'+id+'/artifacts'),
      get<{entries:typeof events.value}>('/security-agent/operations/'+id+'/events', {limit:100}),
    ])
    if (disposed) return
    detail.value=data; artifacts.value=files.entries; events.value=logs.entries; error.value=''
    if (data && (['queued','running'].includes(data.state.status) || (data.state.status==='phase_1_completed' && data.state.request.execution_kind==='threat_surface'))) timer=setTimeout(() => void load(),2500)
  } catch (cause) { if (!disposed) error.value=errorMessage(cause) }
}
async function startPhase2() {
  try { await post('/security-agent/operations/'+id+'/phase-2',{}); await load() }
  catch(cause) { error.value=errorMessage(cause) }
}
async function readThreatModel() {
  try {
    threatModel.value=JSON.stringify(await get('/security-agent/operations/'+id+'/phase-2'),null,2)
    tasks.value=(await get<{items:typeof tasks.value}>('/security-agent/operations/'+id+'/phase-2/tasks',{limit:50})).items
  } catch(cause) { error.value=errorMessage(cause) }
}
async function retryTask(taskId:string) {
  try { await post('/security-agent/operations/'+id+'/phase-2/tasks/'+taskId+'/retry',{}); await load(); await readThreatModel() }
  catch(cause) { error.value=errorMessage(cause) }
}
async function control(action:string) {
  try { await post('/security-agent/operations/'+id+'/control',{action}); await load() }
  catch(cause) { error.value=errorMessage(cause) }
}
async function readArtifact(artifactId:string) {
  try { const data=await get<{markdown:string}>('/security-agent/operations/'+id+'/artifacts/'+artifactId); content.value=data.markdown }
  catch(cause) { error.value=errorMessage(cause) }
}
async function readTrace() {
  try { trace.value=JSON.stringify(await get('/security-agent/operations/'+id+'/trace',{limit:20}),null,2) }
  catch(cause) { error.value=errorMessage(cause) }
}
onMounted(load)
onBeforeUnmount(() => { disposed=true; clearTimeout(timer) })
</script>
<template>
  <RouterLink to="/scans">← 返回任务</RouterLink>
  <header class="page-header"><div><h1>AI 分析 · {{ detail?.state.phase === 2 ? '威胁面分析' : '信息收集' }}</h1><p class="location">{{ id }}</p></div><el-button @click="load">刷新</el-button></header>
  <el-alert v-if="error" :title="error" type="error" :closable="false" />
  <section v-if="detail" class="panel">
    <h2>{{ operationLabels[detail.state.status] || detail.state.status }}</h2>
    <p>模型 {{ detail.state.identity.model }} · {{ detail.state.identity.simulation ? '模拟模式' : '真实模型' }}</p>
    <p v-if="detail.state.phase===1">信息收集任务 {{ detail.recon_tasks.complete }}/{{ detail.recon_tasks.total }} · 失败 {{ detail.recon_tasks.failed }}</p>
    <p v-if="detail.state.phase===2">接口评估任务 {{ detail.threat_tasks.complete }}/{{ detail.threat_tasks.total }} · 失败 {{ detail.threat_tasks.failed }}</p>
    <p class="subtitle">信息收集 → 威胁面分析，Phase 2 完成后停止。威胁场景是待调查假设，不代表已确认漏洞或完成代码安全审计。</p>
    <el-alert v-if="detail.state.error_code" :title="detail.state.error_code" type="warning" :closable="false" />
    <div class="actions">
      <el-button v-if="detail.state.status==='phase_1_completed'" @click="startPhase2">继续威胁面分析</el-button>
      <el-button v-if="detail.state.phase===2" @click="readThreatModel">查看威胁模型和接口任务</el-button>
      <el-button v-if="['queued','running'].includes(detail.state.status)" @click="control('pause')">暂停</el-button>
      <el-button v-if="detail.state.status==='paused'" @click="control('resume')">继续</el-button>
      <el-button v-if="['queued','running','paused'].includes(detail.state.status)" @click="control('cancel')">取消</el-button>
      <el-button v-if="detail.state.request.policy.trace_enabled" @click="readTrace">查看模型对话（前20条）</el-button>
    </div>
    <details v-if="detail.work.artifact_errors.length"><summary>产物校验错误</summary><pre>{{ JSON.stringify(detail.work.artifact_errors,null,2) }}</pre></details>
  </section>
  <section class="panel"><h2>阶段产物（信息收集 / 威胁面分析）</h2><p v-if="!artifacts.length">等待模型生成产物。</p><p v-for="file in artifacts" :key="file.id"><el-button @click="readArtifact(file.id)">{{ file.path }}</el-button> {{ file.status }}</p><pre v-if="content" class="source-code">{{ content }}</pre></section>
  <section v-if="threatModel" class="panel"><h2>版本化威胁模型</h2><pre class="source-code">{{ threatModel }}</pre>
    <p v-for="task in tasks" :key="task.id">{{ task.id }} · {{ task.status }} {{ task.error_code }} <el-button v-if="task.status==='failed' && detail?.state.error_code==='threat_tasks_incomplete'" @click="retryTask(task.id)">重试本任务</el-button></p>
  </section>
  <section v-if="trace" class="panel"><h2>模型交互</h2><pre class="source-code">{{ trace }}</pre></section>
  <section class="panel"><details><summary>执行事件（前100条）</summary><pre>{{ JSON.stringify(events,null,2) }}</pre></details></section>
</template>
