<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { downloadReport, errorMessage, formatTime, get, post, reviewLabels, severityLabels, type Job } from '../api'
import { reportDownload, reportFormats, reportStatusLabels, type AuditReport } from '../report-api'

const route = useRoute()
const router = useRouter()
const jobId = ref(String(route.query.job ?? ''))
const scans = ref<Job[]>([])
const reports = ref<AuditReport[]>([])
const statuses = ref(['pending', 'confirmed', 'false_positive'])
const severities = ref(['critical', 'high', 'medium', 'low'])
const includeAI = ref(true)
const error = ref('')
async function exportFile(path:string){
  try {await downloadReport(path)} catch(e) {error.value=errorMessage(e)}
}
const busy = ref(false)
const offset = ref(0)
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false

async function load(nextOffset = offset.value) {
  clearTimeout(timer)
  try {
    const rows = await get<AuditReport[]>('/reports', { offset: nextOffset, limit: 20, job_id: route.query.job || undefined })
    if (disposed) return
    reports.value = rows
    offset.value = nextOffset
    if (rows.some(item => ['queued', 'running'].includes(item.status))) timer = setTimeout(() => void load(), 2500)
  } catch (cause) {
    error.value = errorMessage(cause)
  }
}

async function generate() {
  busy.value = true
  error.value = ''
  try {
    const report = await post<AuditReport>('/scans/' + jobId.value + '/reports', {
      statuses: statuses.value, severities: severities.value, include_ai: includeAI.value,
    })
    await router.push('/reports/' + report.id)
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  try {
    scans.value = await get<Job[]>('/scans', { status: 'completed', limit: 100 })
    if (jobId.value && !scans.value.some(scan => scan.id === jobId.value)) scans.value.unshift(await get<Job>('/scans/' + jobId.value))
    await load(0)
  } catch (cause) {
    error.value = errorMessage(cause)
  }
})
onBeforeUnmount(() => { disposed = true; clearTimeout(timer) })
</script>

<template>
  <header class="page-header"><div><h1>报告管理</h1><p class="subtitle">保存生成时的审计快照，在线查看并导出四种格式。</p></div></header>
  <section class="panel">
    <h2>生成报告</h2>
    <form class="controls" @submit.prevent="generate">
      <el-select v-model="jobId" filterable placeholder="选择已完成的扫描" aria-label="报告扫描任务">
        <el-option v-for="scan in scans" :key="scan.id" :value="scan.id" :label="scan.project_name + ' · ' + formatTime(scan.created_at)" />
      </el-select>
      <el-select v-model="statuses" multiple collapse-tags collapse-tags-tooltip aria-label="报告审核状态" placeholder="审核状态">
        <el-option v-for="(label, key) in reviewLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-select v-model="severities" multiple collapse-tags collapse-tags-tooltip aria-label="报告严重程度" placeholder="严重程度">
        <el-option v-for="(label, key) in severityLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-checkbox v-model="includeAI">包含历史 AI 发现</el-checkbox>
      <el-button native-type="submit" type="primary" :loading="busy" :disabled="!jobId || !statuses.length || !severities.length">生成四种格式</el-button>
    </form>
    <p class="subtitle">默认包含待审核、已确认与误报。新 Agent 的信息收集产物在任务详情查看。</p>
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
  </section>
  <section class="panel">
    <h2>报告记录</h2>
    <el-table :data="reports" empty-text="暂无报告">
      <el-table-column label="项目" min-width="180"><template #default="{ row }"><RouterLink :to="'/reports/' + row.id">{{ row.project_name }}</RouterLink></template></el-table-column>
      <el-table-column label="生成时间" min-width="170"><template #default="{ row }">{{ formatTime(row.created_at) }}</template></el-table-column>
      <el-table-column label="状态" width="110"><template #default="{ row }"><span class="badge" :class="row.status">{{ reportStatusLabels[row.status] }}</span></template></el-table-column>
      <el-table-column label="发现数量" width="110"><template #default="{ row }">{{ row.metrics.findings ?? '—' }}</template></el-table-column>
      <el-table-column label="导出" min-width="230"><template #default="{ row }"><div v-if="row.status === 'completed'" class="actions"><a v-for="format in reportFormats" :key="format" href="#" @click.prevent="exportFile(reportDownload(row.id,format))">{{ format.toUpperCase() }}</a></div></template></el-table-column>
    </el-table>
    <div class="actions pager"><el-button :disabled="!offset" @click="load(offset - 20)">上一页</el-button><el-button :disabled="reports.length < 20" @click="load(offset + 20)">下一页</el-button><el-button @click="load()">刷新报告</el-button></div>
  </section>
</template>
