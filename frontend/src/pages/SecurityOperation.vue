<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { errorMessage, get, post } from '../api'
import { operationLabels, type Operation } from '../security-agent-api'
const id = String(useRoute().params.id)
const detail = ref<{state:Operation; recon_tasks:{total:number;complete:number;failed:number}; work:{artifact_errors:unknown[]}}>()
const artifacts = ref<Array<{id:string;path:string;status:string}>>([])
const events = ref<Array<{id:number;kind:string;payload:unknown}>>([])
const content = ref('')
const error = ref('')
const trace = ref('')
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
    if (data && ['queued','running'].includes(data.state.status)) timer=setTimeout(() => void load(),2500)
  } catch (cause) { if (!disposed) error.value=errorMessage(cause) }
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
  <header class="page-header"><div><h1>AI 信息收集</h1><p class="location">{{ id }}</p></div><el-button @click="load">刷新</el-button></header>
  <el-alert v-if="error" :title="error" type="error" :closable="false" />
  <section v-if="detail" class="panel">
    <h2>{{ operationLabels[detail.state.status] || detail.state.status }}</h2>
    <p>模型 {{ detail.state.identity.model }} · {{ detail.state.identity.simulation ? '模拟模式' : '真实模型' }}</p>
    <p>信息收集任务 {{ detail.recon_tasks.complete }}/{{ detail.recon_tasks.total }} · 失败 {{ detail.recon_tasks.failed }}</p>
    <p class="subtitle">当前版本仅实现信息收集，不进行威胁建模或漏洞识别。信息收集完成不表示安全审计完成。</p>
    <el-alert v-if="detail.state.error_code" :title="detail.state.error_code" type="warning" :closable="false" />
    <div class="actions">
      <el-button v-if="['queued','running'].includes(detail.state.status)" @click="control('pause')">暂停</el-button>
      <el-button v-if="detail.state.status==='paused'" @click="control('resume')">继续</el-button>
      <el-button v-if="['queued','running','paused'].includes(detail.state.status)" @click="control('cancel')">取消</el-button>
      <el-button v-if="detail.state.request.policy.trace_enabled" @click="readTrace">查看模型对话（前20条）</el-button>
    </div>
    <details v-if="detail.work.artifact_errors.length"><summary>产物校验错误</summary><pre>{{ JSON.stringify(detail.work.artifact_errors,null,2) }}</pre></details>
  </section>
  <section class="panel"><h2>信息收集产物</h2><p v-if="!artifacts.length">等待模型生成产物。</p><p v-for="file in artifacts" :key="file.id"><el-button @click="readArtifact(file.id)">{{ file.path }}</el-button> {{ file.status }}</p><pre v-if="content" class="source-code">{{ content }}</pre></section>
  <section v-if="trace" class="panel"><h2>模型交互</h2><pre class="source-code">{{ trace }}</pre></section>
  <section class="panel"><details><summary>执行事件（前100条）</summary><pre>{{ JSON.stringify(events,null,2) }}</pre></details></section>
</template>
