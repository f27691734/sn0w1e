<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, formatTime, get, post } from '../api'

const props = defineProps<{ findingId: string; reviewStatus: string }>()
interface Environment { id: string; name: string; mode: string; authorization_reference: string; authorized_until: string; cases: {id: string; name: string}[] }
interface Run { id: string; status: string; lease_active: boolean; mode: string; outcome: string | null; environment_name: string; case_id: string; summary: string | null; error: string | null; authorization_reference: string; created_at: string; evidence: {id: string; file_path: string; line: number; role: string; sequence: number; trace_id: string; observed: boolean; note: string; snippet: string}[] }
const config = ref<{enabled: boolean; reason: string; environments: Environment[]}>()
const runs = ref<Run[]>([])
const environmentId = ref('')
const caseId = ref('')
const token = ref('')
const note = ref('')
const consent = ref(false)
const busy = ref(false)
const error = ref('')
const selected = computed(() => config.value?.environments.find(value => value.id === environmentId.value))
const labels: Record<string,string> = { queued:'等待验证', running:'用例执行中', completed:'验证已结束', failed:'验证失败', cancelled:'已取消' }
const outcomes: Record<string,string> = {reproduced:'本用例复现',not_reproduced:'本用例未复现',inconclusive:'证据待核实'}
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false
async function refresh() {
  clearTimeout(timer)
  try {
    const values = await get<Run[]>('/findings/' + props.findingId + '/verifications')
    if (disposed) return
    runs.value = values
    if (values.some(run => run.lease_active)) timer = setTimeout(() => void refresh(), 2000)
  } catch (cause) { error.value = errorMessage(cause) }
}
async function start() {
  if (!selected.value) return
  busy.value = true; error.value = ''
  try {
    await post('/findings/' + props.findingId + '/verifications', { environment_id:environmentId.value, case_id:caseId.value,
      acknowledge_isolated:consent.value, authorization_reference:selected.value.authorization_reference,
      authorization_note:note.value, authorization_token:token.value })
    consent.value = false
    await refresh()
  } catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false }
}
async function cancel(run: Run) {
  busy.value = true; error.value = ''
  try { await post('/verifications/' + run.id + '/cancel', {authorization_token:token.value}); await refresh() }
  catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false }
}
watch(environmentId, () => { caseId.value = selected.value?.cases[0]?.id ?? ''; consent.value = false })
watch(() => [props.findingId, props.reviewStatus], async () => {
  try {
    config.value = await get('/verification/environments', { finding_id:props.findingId })
    if (!environmentId.value) environmentId.value = config.value?.environments[0]?.id ?? ''
    await refresh()
  } catch (cause) { error.value = errorMessage(cause) }
}, {immediate:true})
onBeforeUnmount(() => { disposed = true; clearTimeout(timer); token.value = '' })
</script>

<template>
  <section class="panel">
    <h2>隔离验证</h2>
    <p class="subtitle">仅运行已登记环境的预置回归用例。验证结论与人工审核状态独立保存。</p>
    <p v-if="config?.reason" class="subtitle">{{ config.reason }}</p>
    <template v-if="config?.enabled && config.environments.length">
      <p v-if="reviewStatus !== 'confirmed'" class="subtitle">请先人工确认发现，再提交授权验证。</p>
      <form @submit.prevent="start">
        <div class="controls">
          <el-select v-model="environmentId" aria-label="隔离环境"><el-option v-for="item in config.environments" :key="item.id" :value="item.id" :label="item.name" /></el-select>
          <el-select v-model="caseId" aria-label="预置验证用例"><el-option v-for="item in selected?.cases ?? []" :key="item.id" :value="item.id" :label="item.name" /></el-select>
        </div>
        <p v-if="selected" class="subtitle">{{ selected.mode === 'fixture' ? '协议演示，不证明真实漏洞复现' : '隔离回归模式' }} · 授权 {{ selected.authorization_reference }} · 有效至 {{ formatTime(selected.authorized_until) }}</p>
        <el-input v-model="note" maxlength="1000" placeholder="说明本次验证的授权依据与范围（至少 10 字）" aria-label="验证授权说明" />
        <el-input v-model="token" type="password" maxlength="256" autocomplete="off" placeholder="管理员发放的隔离验证提交令牌" aria-label="隔离验证提交令牌" />
        <div class="actions">
          <el-checkbox v-model="consent">我确认该环境已获授权、与生产隔离，且本用例为非破坏性验证。</el-checkbox>
          <el-button type="primary" native-type="submit" :loading="busy" :disabled="reviewStatus !== 'confirmed' || !consent || !caseId || note.trim().length < 10 || token.length < 32 || runs.some(run => run.lease_active)">启动受控验证</el-button>
        </div>
      </form>
    </template>
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
    <p v-if="!runs.length" class="subtitle">暂无隔离验证记录。</p>
    <article v-for="run in runs" :key="run.id" class="flow-evidence">
      <h3>{{ labels[run.status] }} · {{ run.environment_name }} / {{ run.case_id }}</h3>
      <p>{{ run.mode === 'fixture' ? '协议演示' : '隔离回归' }} · {{ run.outcome ? outcomes[run.outcome] : '尚无结论' }} · {{ formatTime(run.created_at) }}</p>
      <p v-if="run.summary">{{ run.summary }}</p>
      <el-alert v-if="run.error" :title="run.error" type="error" :closable="false" />
      <el-button v-if="['queued','running'].includes(run.status)" :disabled="busy || token.length < 32" @click="cancel(run)">{{ run.status === 'running' ? '取消接收结果' : '取消排队' }}</el-button>
      <p v-if="run.status === 'cancelled' && run.lease_active" class="subtitle">正在等待 Worker 释放执行槽，已发出的请求无法撤回。</p>
      <details v-if="run.evidence.length"><summary>查看程序绑定的运行观测</summary><div v-for="(item, index) in run.evidence" :key="index"><p class="location">{{ item.file_path }}:{{ item.line }} · {{ item.role }} · {{ item.trace_id }} / {{ item.sequence }} · {{ item.observed ? '已观测' : '本用例未观测' }}</p><p>{{ item.note }}</p><pre class="code">{{ item.snippet }}</pre></div></details>
    </article>
  </section>
</template>
