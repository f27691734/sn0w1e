<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, formatTime, get } from '../api'
import type { AgentTraceDetail, AgentTracePage, AgentTraceSummary, TraceMessage, TracePayload } from '../agent-api'

const props = defineProps<{runId: string; enabled: boolean; status: string}>()
const entries = ref<AgentTraceSummary[]>([])
const details = ref<Record<number, AgentTraceDetail>>({})
const loading = ref<Record<number, boolean>>({})
const error = ref('')
const truncated = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined
let generation = 0
let disposed = false
const labels: Record<string,string> = {model_request:'模型请求',model_response:'模型原始响应',model_error:'模型调用错误',
  tool_request:'工具请求',tool_result:'工具返回与回填',validation:'输出校验',final_result:'程序处理后的最终结果'}

function pretty(value: unknown): string {
  if (typeof value === 'string') return value
  return JSON.stringify(value, null, 2) ?? ''
}
function responseMessages(payload: TracePayload): TraceMessage[] {
  if (payload.message) return [payload.message]
  try {
    const value = JSON.parse(payload.body ?? '')
    return Array.isArray(value.choices) ? value.choices.map((item: {message?: TraceMessage}) => item.message).filter(Boolean) : []
  } catch { return [] }
}
async function refresh() {
  clearTimeout(timer)
  if (!props.enabled || disposed) return
  const stamp = generation
  try {
    const after = entries.value.at(-1)?.id ?? 0
    const result = await get<AgentTracePage>('/agent-runs/' + props.runId + '/trace', {after})
    if (stamp !== generation || disposed) return
    const known = new Set(entries.value.map(item => item.id))
    entries.value.push(...result.entries.filter(item => !known.has(item.id)))
    truncated.value = result.truncated
    if (['queued','running'].includes(props.status)) timer = setTimeout(() => void refresh(), 2000)
  } catch (cause) {
    if (stamp === generation && !disposed) {
      error.value = errorMessage(cause)
      if (['queued','running'].includes(props.status)) timer = setTimeout(() => void refresh(), 5000)
    }
  }
}
async function expand(event: Event, id: number) {
  if (!(event.target as HTMLDetailsElement).open || details.value[id] || loading.value[id]) return
  const stamp = generation
  loading.value[id] = true
  try {
    const result = await get<AgentTraceDetail>('/agent-runs/' + props.runId + '/trace/' + id)
    if (stamp === generation && !disposed) details.value[id] = result
  } catch (cause) { if (stamp === generation && !disposed) error.value = errorMessage(cause) }
  finally { if (stamp === generation && !disposed) loading.value[id] = false }
}
watch(() => props.runId, () => {
  generation++; clearTimeout(timer)
  entries.value = []; details.value = {}; loading.value = {}; error.value = ''; truncated.value = false
  void refresh()
}, {immediate:true})
watch(() => props.status, () => void refresh())
onBeforeUnmount(() => { disposed = true; generation++; clearTimeout(timer) })
</script>

<template>
  <section class="agent-trace">
    <h4>Agent 完整对话</h4>
    <p v-if="!enabled" class="subtitle">本次任务未开启记录，无法补录。可在启动新审计前打开“记录完整对话”。</p>
    <template v-else>
      <p class="subtitle">按执行顺序查看每轮请求、模型响应和工具结果。平台凭据已脱敏，记录保存在本部署中。</p>
      <el-alert v-if="truncated" type="warning" title="部分记录达到大小限制，已截断或停止保存；请查看相应记录说明。" :closable="false" />
      <p v-if="!entries.length" class="subtitle">{{ ['queued','running'].includes(status) ? '尚无对话记录，任务执行后会自动出现。' : '本次没有保存对话记录，请查看任务状态及错误信息。' }}</p>
      <details v-for="entry in entries" :key="entry.id" class="trace-entry" @toggle="expand($event, entry.id)">
        <summary>{{ entry.model_call ? '第 ' + entry.model_call + ' 轮 · ' : '' }}{{ labels[entry.kind] ?? entry.kind }}{{ entry.tool_name ? ' · ' + entry.tool_name : '' }} · {{ formatTime(entry.created_at) }}</summary>
        <p v-if="loading[entry.id]" class="subtitle">正在加载记录……</p>
        <template v-if="details[entry.id]">
          <p v-if="entry.tool_call_id" class="subtitle">工具调用 ID：{{ entry.tool_call_id }}</p>
          <el-alert v-if="entry.truncated" :title="details[entry.id].payload.notice ?? '本条记录已截断。'" type="warning" :closable="false" />
          <p v-if="details[entry.id].payload.elapsed_ms !== undefined" class="subtitle">耗时 {{ details[entry.id].payload.elapsed_ms }} ms</p>
          <template v-if="entry.kind === 'model_request'">
            <article v-for="(message, index) in details[entry.id].payload.request?.messages ?? []" :key="index">
              <strong>{{ message.role }}{{ message.tool_call_id ? ' · ' + message.tool_call_id : '' }}</strong>
              <pre class="code">{{ pretty(message.content) }}</pre>
              <pre v-if="message.tool_calls" class="code">{{ pretty(message.tool_calls) }}</pre>
            </article>
          </template>
          <template v-else-if="entry.kind === 'model_response'">
            <article v-for="(message,index) in responseMessages(details[entry.id].payload)" :key="index">
              <strong>assistant</strong><pre class="code">{{ pretty(message.content) }}</pre>
              <pre v-if="message.tool_calls" class="code">{{ pretty(message.tool_calls) }}</pre>
            </article>
            <details><summary>查看原始响应正文</summary><pre class="code">{{ details[entry.id].payload.body ?? pretty(details[entry.id].payload.message) }}</pre></details>
          </template>
          <template v-else-if="entry.kind === 'tool_result'">
            <el-alert v-if="details[entry.id].payload.delivered_in_full === false" title="工具原始结果与实际提交给模型的内容不同，请对照查看。" type="warning" :closable="false" />
            <p>工具原始返回</p><pre class="code">{{ pretty(details[entry.id].payload.raw_result) }}</pre>
            <p>实际回填模型的内容</p><pre class="code">{{ pretty(details[entry.id].payload.delivered_message?.content) }}</pre>
          </template>
          <pre v-else class="code">{{ pretty(details[entry.id].payload) }}</pre>
          <details><summary>查看本条完整记录 JSON</summary><pre class="code">{{ pretty(details[entry.id].payload) }}</pre></details>
        </template>
      </details>
    </template>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
  </section>
</template>

<style scoped>
.agent-trace { margin-top: 20px; }
.trace-entry { margin: 12px 0; padding: 12px; border: 1px solid var(--el-border-color); border-radius: 6px; }
summary { cursor: pointer; overflow-wrap: anywhere; }
.code { max-height: 480px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
article { margin: 14px 0; }
</style>
