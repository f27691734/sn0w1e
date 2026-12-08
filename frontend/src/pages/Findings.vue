<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { errorMessage, findingTypeLabels, get, reviewLabels, severityLabels, type Finding, type ReviewStatus, type Severity } from '../api'

const jobId = useRoute().query.job
const findings = ref<Finding[]>([])
const severity = ref<Severity>()
const review = ref<ReviewStatus>()
const findingType = ref<string>()
const engine = ref<string>()
const analysisKind = ref<string>()
const search = ref('')
const offset = ref(0)
const pageSize = 20
const loading = ref(false)
const error = ref('')

async function load(nextOffset = 0) {
  loading.value = true
  error.value = ''
  try {
    findings.value = await get<Finding[]>('/findings', {
      job_id: jobId, severity: severity.value || undefined,
      status: review.value || undefined, finding_type: findingType.value || undefined,
      engine: engine.value || undefined, analysis_kind: analysisKind.value || undefined,
      q: search.value.trim(), offset: nextOffset, limit: pageSize,
    })
    offset.value = nextOffset
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    loading.value = false
  }
}

onMounted(() => load())
</script>

<template>
  <RouterLink v-if="jobId" class="back" :to="'/scans/' + jobId">← 返回扫描详情</RouterLink>
  <header class="page-header">
    <div><h1>漏洞列表</h1><p class="subtitle">查看规则发现及人工审核结果。</p></div>
  </header>
  <section class="panel">
    <form class="controls" @submit.prevent="load()">
      <el-input v-model="search" maxlength="120" placeholder="标题或文件路径" aria-label="搜索发现" />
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
    <el-table v-loading="loading" :data="findings" empty-text="没有匹配的发现">
      <el-table-column label="发现" min-width="170">
        <template #default="{ row }"><RouterLink :to="'/findings/' + row.id">{{ row.title }}</RouterLink></template>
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
