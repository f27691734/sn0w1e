<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { errorMessage, findingTypeLabels, get, reviewLabels, severityLabels, type Finding, type ReviewStatus, type Severity } from '../api'

const jobId = useRoute().query.job
const findings = ref<Finding[]>([])
const presentations = ref<Record<string,{title:string;summary:string}>>({})
const presentationUnavailable = ref(false)
let v2 = false
let request = 0
const severity = ref<Severity>()
const review = ref<ReviewStatus>()
const findingType = ref<string>()
const engine = ref<string>()
const analysisKind = ref<string | undefined>('discovery')
const search = ref('')
const offset = ref(0)
const pageSize = 20
const loading = ref(false)
const error = ref('')

async function load(nextOffset = 0) {
  const serial = ++request
  loading.value = true
  error.value = ''
  try {
    const values = await get<Finding[]>('/findings', {
      job_id: jobId, severity: severity.value || undefined,
      status: review.value || undefined, finding_type: findingType.value || undefined,
      engine: engine.value || undefined, analysis_kind: analysisKind.value || undefined,
      q: search.value.trim(), offset: nextOffset, limit: pageSize,
    })
    let display: Record<string,{title:string;summary:string}> = {}
    let unavailable = false
    const ids = values.filter(item => item.engine === 'ai').map(item => item.id)
    if (v2 && ids.length) {
      try { display = await get('/agent-v2/finding-presentations', {ids:ids.join(',')}) }
      catch { unavailable = true }
    }
    if (serial !== request) return
    findings.value = values; presentations.value = display; presentationUnavailable.value = unavailable; offset.value = nextOffset
  } catch (cause) {
    if (serial === request) error.value = errorMessage(cause)
  } finally {
    if (serial === request) loading.value = false
  }
}

onMounted(async () => { try { v2 = (await get<{engine_version?:string}>('/agent/config')).engine_version === 'v2' } catch { /* Business findings remain readable without an Agent. */ } await load() })
</script>

<template>
  <RouterLink v-if="jobId" class="back" :to="'/scans/' + jobId">← 返回扫描详情</RouterLink>
  <header class="page-header">
    <div><h1>安全发现</h1><p class="subtitle">漏洞风险与安全规范分开查看。待审核是风险候选，人工确认与误报状态单独标记。</p></div>
  </header>
  <section class="panel">
    <div class="actions"><el-button :type="analysisKind==='discovery'?'primary':'default'" @click="analysisKind='discovery';load()">漏洞风险</el-button><el-button :type="analysisKind==='standards'?'primary':'default'" @click="analysisKind='standards';load()">安全规范关注项</el-button><el-button @click="analysisKind=undefined;load()">全部发现</el-button></div>
    <form class="controls" @submit.prevent="load()">
      <el-input v-model="search" maxlength="120" placeholder="原始标题或文件路径" aria-label="搜索发现" />
      <el-select v-model="severity" clearable placeholder="严重程度" aria-label="严重程度">
        <el-option v-for="(label, key) in severityLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-select v-model="review" clearable placeholder="审核状态" aria-label="审核状态">
        <el-option v-for="(label, key) in reviewLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-select v-model="findingType" clearable placeholder="发现类型" aria-label="发现类型">
        <el-option v-for="(label, key) in findingTypeLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-select v-model="engine" clearable placeholder="扫描来源" aria-label="扫描来源">
        <el-option value="semgrep" label="Semgrep" />
        <el-option value="ai" label="AI" />
        <el-option value="mock" label="Mock" />
      </el-select>
      <el-select v-model="analysisKind" clearable placeholder="审计流程" aria-label="审计流程">
        <el-option value="standards" label="安全规范检查" />
        <el-option value="discovery" label="漏洞候选挖掘" />
      </el-select>
      <el-button native-type="submit" type="primary" :loading="loading">搜索</el-button>
    </form>
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="presentationUnavailable" type="warning" title="中文摘要暂不可用，当前显示原始发现；可稍后刷新。" :closable="false" />
    <el-table v-loading="loading" :data="findings" empty-text="没有匹配的发现">
      <el-table-column label="标题与漏洞总结" min-width="340">
        <template #default="{ row }"><RouterLink :to="'/findings/' + row.id"><strong>{{ presentations[row.id]?.title??row.title }}</strong></RouterLink><p class="finding-summary">{{ presentations[row.id]?.summary??(row.analysis_kind==='standards'?'安全规范关注项，需结合项目上下文评估安全影响。':'静态规则提出的风险候选，需要结合代码上下文和人工审核确认。') }}</p></template>
      </el-table-column>
      <el-table-column label="来源" width="100">
        <template #default="{ row }">{{ row.engine === 'ai' ? 'AI' : row.engine === 'semgrep' ? 'Semgrep' : 'Mock' }}</template>
      </el-table-column>
      <el-table-column label="类型" min-width="130">
        <template #default="{ row }">{{ findingTypeLabels[row.finding_type] ?? row.finding_type }}</template>
      </el-table-column>
      <el-table-column label="严重程度" width="100">
        <template #default="{ row }">{{ severityLabels[row.severity as Severity] }}</template>
      </el-table-column>
      <el-table-column label="置信度" width="86">
        <template #default="{ row }">{{ Math.round(row.confidence * 100) }}%</template>
      </el-table-column>
      <el-table-column label="文件位置" min-width="165">
        <template #default="{ row }"><span class="location">{{ row.file_path }}:{{ row.line }}</span></template>
      </el-table-column>
      <el-table-column label="审核状态" width="100">
        <template #default="{ row }"><el-tag>{{ reviewLabels[row.status as ReviewStatus] }}</el-tag></template>
      </el-table-column>
    </el-table>
    <div class="actions pager">
      <el-button :disabled="!offset || loading" @click="load(offset - pageSize)">上一页</el-button>
      <el-button :disabled="findings.length < pageSize || loading" @click="load(offset + pageSize)">下一页</el-button>
    </div>
  </section>
</template>

<style scoped>
.finding-summary{font-size:13px;color:#606266;line-height:1.65;margin:6px 0;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
</style>
