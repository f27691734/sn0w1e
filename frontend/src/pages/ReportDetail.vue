<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { downloadReport, reportFile, errorMessage, formatTime, get } from '../api'
import { reportDownload, reportFormats, reportStatusLabels, type AuditReport } from '../report-api'

const id = String(useRoute().params.id)
const preview=ref('')
const report = ref<AuditReport>()
const error = ref('')
async function exportFile(path:string){
  try {await downloadReport(path)} catch(e) {error.value=errorMessage(e)}
}
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false
async function load() {
  clearTimeout(timer)
  try {
    const value = await get<AuditReport>('/reports/' + id)
    if (disposed) return
    report.value = value
    error.value = ''
    if(value.status==='completed' && !preview.value) {
      const blob=await reportFile('/api/v1/reports/'+id+'/view')
      if(!disposed) preview.value=URL.createObjectURL(blob)
    }
    if (['queued', 'running'].includes(value.status)) timer = setTimeout(() => void load(), 2000)
  } catch (cause) {
    error.value = errorMessage(cause)
    if (!disposed) timer = setTimeout(() => void load(), 5000)
  }
}
function ratio(value?: number | null) { return value == null ? '—' : Math.round(value * 100) + '%' }
onMounted(load)
onBeforeUnmount(() => { disposed = true; clearTimeout(timer); if(preview.value) URL.revokeObjectURL(preview.value) })
</script>

<template>
  <RouterLink class="back" to="/reports">← 返回报告管理</RouterLink>
  <header class="page-header"><div><h1>{{ report?.project_name ?? '报告详情' }}</h1><p v-if="report" class="subtitle">{{ reportStatusLabels[report.status] }} · {{ formatTime(report.created_at) }}</p></div><RouterLink v-if="report" class="el-button" :to="'/scans/' + report.job_id">查看扫描任务</RouterLink></header>
  <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
  <template v-if="report">
    <section class="panel">
      <p v-if="['queued', 'running'].includes(report.status)">后台正在生成 HTML、PDF、JSON 和 SARIF，页面会自动刷新。</p>
      <el-alert v-if="report.error" class="error" :title="report.error" type="error" :closable="false" />
      <template v-if="report.status === 'completed'">
        <div class="actions"><a v-for="format in reportFormats" :key="format" class="el-button" href="#" @click.prevent="exportFile(reportDownload(id,format))">导出 {{ format.toUpperCase() }}</a></div>
        <p>发现 {{ report.metrics.findings }} · 已审核 {{ report.metrics.reviewed }} · 已审核误报占比 {{ ratio(report.metrics.reviewed_false_positive_ratio) }}</p>
        <p class="subtitle">已关联调用占比 {{ ratio(report.metrics.resolved_call_ratio) }} · AI 证据关联完整占比 {{ ratio(report.metrics.ai_evidence_complete_ratio) }}</p>
        <p class="location">快照 SHA256 {{ report.snapshot_sha256 }}</p>
        <p class="subtitle">本报告保存生成时的数据，后续审核更新需重新生成。</p>
        <el-alert v-for="warning in report.warnings" :key="warning" class="error" :title="warning" type="warning" :closable="false" />
        <details><summary>查看导出文件校验值</summary><p v-for="(artifact, format) in report.artifacts" :key="format" class="location">{{ format }} · {{ artifact.size }} 字节 · {{ artifact.sha256 }}</p></details>
      </template>
    </section>
    <section v-if="report.status === 'completed'" class="panel report-preview"><h2>在线报告</h2><iframe v-if="preview" :src="preview" title="审计报告在线预览" sandbox="" referrerpolicy="no-referrer"></iframe></section>
  </template>
</template>
