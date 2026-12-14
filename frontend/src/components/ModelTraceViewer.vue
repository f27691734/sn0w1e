<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { errorMessage, get } from '../api'

const props = defineProps<{ operationId: string }>()
const emit = defineEmits<{ close: [] }>()
interface TraceEvent {
  id: number; phase: number; session_id: string; kind: string
  created_at: string; simulation: boolean; payload: Record<string, unknown>
}
interface TracePage { entries: TraceEvent[]; next_after: number | null; next_before:number|null; trace_truncated: boolean }
const latest=ref(true)
const search=ref('')
function reset(){cursors.value=[0];expanded.value=new Set();void load(0,0)}
const entries = ref<TraceEvent[]>([])
const expanded = ref(new Set<number>())
const cursors = ref([0])
const page = ref(0)
const next = ref<number | null>(null)
const loading = ref(false)
const error = ref('')
const truncated = ref(false)
let disposed = false
const labels: Record<string, string> = {
  model_request: '请求 · 平台 → 大模型',
  model_response: '响应 · 大模型 → 平台',
  tool_result: '工具结果 · 工具 → Agent',
}
const roles: Record<string, string> = { system: '系统指令', developer: '开发指令', user: '用户 / 任务', assistant: '历史模型消息', tool: '工具消息' }
const object = (value: unknown): Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
function format(value: unknown): string {
  if (typeof value === 'string') return value
  return JSON.stringify(value, null, 2) ?? ''
}
function requestPayload(row: TraceEvent) { return object(row.payload.request ?? row.payload) }
function messages(row: TraceEvent) {
  const value = requestPayload(row).messages
  return Array.isArray(value) ? value.map(object) : []
}
function response(row: TraceEvent) {
  if (row.payload.format === 'openai_http') {
    try { return object(JSON.parse(String(row.payload.body ?? ''))) }
    catch { return {} }
  }
  return row.payload
}
function choices(row: TraceEvent) {
  const value = response(row)
  return Array.isArray(value.choices) ? value.choices.map(object) : value.role || value.content != null || value.tool_calls ? [{ message: value }] : []
}
function calls(message: unknown) {
  const value = object(message).tool_calls
  return Array.isArray(value) ? value.map(object) : []
}
function toggle(event: Event, id: number) {
  if (disposed || !entries.value.some(row => row.id === id)) return
  const updated = new Set(expanded.value)
  if ((event.currentTarget as HTMLDetailsElement).open) updated.add(id)
  else updated.delete(id)
  expanded.value = updated
}
async function load(cursor: number, target: number) {
  if (loading.value) return
  loading.value = true; error.value = ''
  try {
    const data = await get<TracePage>('/security-agent/operations/' + props.operationId + '/trace', { latest: latest.value, before: latest.value && cursor ? cursor : undefined, after:latest.value ? 0 : cursor,limit:20 })
    if (disposed) return
    if (target !== page.value) expanded.value = new Set()
    if (target === cursors.value.length) cursors.value.push(cursor)
    entries.value = data.entries; next.value = latest.value ? data.next_before : data.next_after; truncated.value = data.trace_truncated; page.value = target
  } catch (cause) { if (!disposed) error.value = errorMessage(cause) }
  finally { if (!disposed) loading.value = false }
}
onMounted(() => void load(0, 0))
onBeforeUnmount(() => { disposed = true })
</script>

<template>
  <section class="panel trace-viewer" aria-label="模型对话查看器">
    <div class="trace-heading">
      <div><h2>模型对话</h2><p class="subtitle">请求中的历史 assistant 消息属于发送上下文。请查看单独的响应记录。</p></div>
      <el-button @click="emit('close')">关闭对话面板</el-button>
    </div>
    <div class="actions">
      <el-checkbox v-model="latest" :disabled="loading" @change="reset">最新在前</el-checkbox>
      <el-input v-model="search" clearable style="max-width:260px" placeholder="在当前页搜内容、工具或会话 ID"/>
      <el-button :disabled="loading" @click="load(cursors[page], page)">刷新当前页</el-button>
      <el-button :disabled="!expanded.size" @click="expanded = new Set()">收起全部记录</el-button>
      <span aria-live="polite">第 {{ page + 1 }} 页 · 当前 {{ entries.length }} 条</span>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="truncated" title="记录曾达到存储上限。新版优先保留最近记录，超限单条记录和部分历史可能缺失。" type="warning" :closable="false" />
    <p v-if="loading" role="status">正在读取对话记录…</p>
    <p v-if="!loading && !entries.length && !error">当前没有已保存的对话记录。</p>
    <details v-for="row in entries.filter(e=>!search || JSON.stringify(e).toLowerCase().includes(search.toLowerCase()))" :key="row.id" class="trace-card" :class="row.kind" :open="expanded.has(row.id)" @toggle="toggle($event, row.id)">
      <summary>
        <strong>{{ labels[row.kind] || '其他记录 · ' + row.kind }}</strong>
        <span>#{{ row.id }} · 阶段 {{ row.phase }} · {{ row.simulation ? '模拟' : '真实模型' }}</span>
        <time>{{ row.created_at }}</time>
        <span class="location">会话 {{ row.session_id }}</span>
      </summary>
      <div v-if="expanded.has(row.id)" class="trace-body">
        <template v-if="row.kind === 'model_request'">
          <h3>发送给大模型的请求</h3>
          <p v-if="requestPayload(row).model">模型：{{ requestPayload(row).model }}</p>
          <p>以下消息均属于本次请求上下文，按发送顺序列出。</p>
          <details v-for="(message, index) in messages(row)" :key="index" class="trace-message">
            <summary>消息 {{ index + 1 }} · {{ roles[String(message.role)] || message.role || '未知角色' }}</summary>
            <pre>{{ format(message.content) || '（无文本内容）' }}</pre>
            <details v-if="message.tool_calls"><summary>该历史消息中的工具调用</summary><pre>{{ format(message.tool_calls) }}</pre></details>
          </details>
          <details><summary>本次请求开放的工具定义</summary><pre>{{ format(requestPayload(row).tools ?? []) }}</pre></details>
        </template>
        <template v-else-if="row.kind === 'model_response'">
          <h3>大模型返回的响应</h3>
          <p v-if="row.payload.transport==='sse_assembled'">流式响应已合并，仅展示对外正文、工具调用和用量。</p>
          <p v-if="row.payload.status_code != null">HTTP 状态：{{ row.payload.status_code }}</p>
          <el-alert v-if="row.payload.body_complete === false" title="响应体未完整接收，不能视为完整模型结果。" type="warning" :closable="false" />
          <p v-if="!choices(row).length">未解析出常规消息，请展开原始记录检查响应体或错误信息。</p>
          <article v-for="(choice, index) in choices(row)" :key="index">
            <p v-if="choice.finish_reason">响应 {{ index + 1 }} · 结束原因：{{ choice.finish_reason }}</p>
            <details class="trace-message"><summary>响应正文 · 展开 / 收起</summary><pre>{{ format(object(choice.message).content) || '（本次没有文本正文；请检查工具调用）' }}</pre></details>
            <details v-for="(call, callIndex) in calls(choice.message)" :key="callIndex" class="trace-message">
              <summary>模型请求调用工具 · {{ object(call.function).name || '未知工具' }} · {{ call.id }}</summary>
              <pre>{{ format(object(call.function).arguments) }}</pre>
            </details>
          </article>
        </template>
        <template v-else-if="row.kind === 'tool_result'">
          <h3>工具执行结果（不是大模型响应）</h3>
          <p>工具：{{ row.payload.tool_id }} · 调用 ID：{{ row.payload.call_id }} · 状态：{{ row.payload.status }}</p>
          <pre>{{ format(row.payload) }}</pre>
        </template>
        <details class="trace-message"><summary>原始记录 JSON · 展开 / 收起</summary><pre>{{ format(row.payload) }}</pre></details>
      </div>
    </details>
    <div class="actions trace-pager">
      <el-button :disabled="loading || page === 0" @click="load(cursors[page - 1], page - 1)">上一页</el-button>
      <el-button :disabled="loading || next === null" @click="next !== null && load(next, page + 1)">下一页</el-button>
      <span v-if="!loading && next === null">已到当前记录末尾，可刷新获取新增记录。</span>
    </div>
  </section>
</template>

<style scoped>
.trace-heading+.actions{margin-top:16px}
.model_request>summary strong{color:var(--info)}
.model_response>summary strong{color:var(--good)}
.tool_result>summary strong{color:var(--warn)}
.trace-card>summary{font-size:13px;border-radius:7px}
.trace-card>summary:hover{color:var(--primary)}
.trace-heading { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; }
.trace-heading h2 { margin-top:0; }
.trace-card { border:1px solid var(--border); border-left:3px solid #64748b; border-radius:8px; margin-top:14px; }
.trace-card.model_request { border-left-color:#2563eb; }
.trace-card.model_response { border-left-color:#15803d; }
.trace-card.tool_result { border-left-color:#b45309; }
.trace-card > summary { padding:14px; cursor:pointer; overflow-wrap:anywhere; background:var(--tint); }
.trace-card > summary strong { margin-right:14px; }
.trace-card > summary span, time { margin-right:12px; font-size:12px; }
.trace-card > summary .location { display:block; margin-top:7px; }
.trace-body { padding:4px 16px 16px; min-width:0; }
.trace-message, .trace-body > details { border:1px solid var(--border); padding:10px; border-radius:6px; margin:10px 0; }
.trace-body summary { cursor:pointer; overflow-wrap:anywhere; }
pre { white-space:pre-wrap; overflow-wrap:anywhere; max-height:440px; overflow:auto; background:var(--tint); padding:12px; border-radius:6px; }
.trace-pager { margin-top:16px; }
@media(max-width:600px) { .trace-heading { flex-direction:column; } }
</style>
