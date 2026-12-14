<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import CodeFiles from '../components/CodeFiles.vue'
import ContextExplorer from '../components/ContextExplorer.vue'
import { access, errorMessage, formatTime, get, jobLabels, scannerLabels, type Job, type ScanEvent } from '../api'

const id = String(useRoute().params.id)
const scan = ref<Job>()
const events = ref<ScanEvent[]>([])
const error = ref('')
const streamError = ref(false)
let stream: EventSource | undefined
let disposed = false

async function refresh() {
  try {
    scan.value = await get<Job>('/scans/' + id)
    error.value = ''
  } catch (cause) {
    error.value = errorMessage(cause)
  }
}

let poll: ReturnType<typeof setTimeout>
async function loadEvents(){
  try {
    const rows=await get<ScanEvent[]>('/scans/'+id+'/events',{after:events.value.at(-1)?.id||0})
    events.value.push(...rows)
    streamError.value=false
    await refresh()
    if(!rows.length && ['failed','completed'].includes(scan.value?.status||''))return
  } catch { streamError.value=true }
  if(!disposed) poll=setTimeout(loadEvents,2500)
}
function subscribe() {
  if(access.enabled){void loadEvents();return}
  stream = new EventSource('/api/v1/scans/' + id + '/stream')
  stream.onopen = () => { streamError.value = false }
  stream.onerror = () => { streamError.value = true }
  stream.addEventListener('scan-event', (event: MessageEvent<string>) => {
    const log = JSON.parse(event.data) as ScanEvent
    if (!events.value.some(item => item.id === log.id)) events.value.push(log)
    if (log.event === 'started') void refresh()
  })
  stream.addEventListener('scan-end', () => {
    stream?.close()
    void refresh()
  })
}

onMounted(async () => {
  await refresh()
  if (!disposed && scan.value) subscribe()
})
onBeforeUnmount(() => {
  disposed = true
  clearTimeout(poll)
  stream?.close()
})
</script>

<template>
  <RouterLink class="back" to="/scans">← 返回扫描任务</RouterLink>
  <header class="page-header">
    <div><h1>{{ scan?.project_name ?? '扫描详情' }}</h1><p v-if="scan" class="subtitle location">{{ scan.id }}</p></div>
    <RouterLink v-if="scan" class="el-button el-button--primary" :to="{ path: '/findings', query: { job: scan.id } }">
      查看发现
    </RouterLink>
    <RouterLink v-if="scan?.status === 'completed'" class="el-button" :to="{ path: '/reports', query: { job: scan.id } }">生成报告</RouterLink>
  </header>
  <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
  <template v-if="scan">
    <section class="panel">
      <h2>{{ scan.scanner === 'static' ? '静态扫描与索引进度' : '扫描进度' }} <span class="badge" :class="scan.status">{{ jobLabels[scan.status] }}</span></h2>
      <el-progress :percentage="scan.progress" :status="scan.status === 'failed' ? 'exception' : undefined" />
      <p>扫描引擎 {{ scannerLabels[scan.scanner] }}</p>
      <p>识别语言 {{ scan.languages.join('、') || '—' }}</p>
      <p v-if="scan.technologies.length">识别技术栈 {{ scan.technologies.join('、') }}</p>
      <p>开始于 {{ formatTime(scan.created_at) }} · 结束于 {{ formatTime(scan.finished_at) }}</p>
      <el-alert v-for="warning in scan.warnings" :key="warning" class="error" :title="warning" type="warning" :closable="false" />
      <el-alert v-if="scan.error" :title="scan.error" type="error" :closable="false" />
    </section>
    <CodeFiles v-if="scan.scanner === 'static'" :job-id="scan.id" :status="scan.status" />
    <ContextExplorer v-if="scan.scanner === 'static'" :job-id="scan.id" :status="scan.context_status" :summary="scan.context_summary" />
    <section class="panel">
      <h2>扫描日志</h2>
      <el-alert v-if="streamError" class="error" title="实时日志暂时断开，正在重连。" type="warning" :closable="false" />
      <ul class="event-list" aria-live="polite">
        <li v-for="event in events" :key="event.id"><time>{{ formatTime(event.created_at) }}</time>{{ event.message }}</li>
        <li v-if="!events.length">等待扫描日志。</li>
      </ul>
    </section>
  </template>
</template>
