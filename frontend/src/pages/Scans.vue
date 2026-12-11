<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { errorMessage, formatTime, get, jobLabels, type Job, type JobStatus } from '../api'

import { operationLabels, type Operation } from '../security-agent-api'
const operations = ref<Array<{id:string;state:Operation}>>([])
async function loadOperations() {
  try { operations.value=await get<Array<{id:string;state:Operation}>>('/security-agent/operations') }
  catch(cause) { error.value=errorMessage(cause) }
}

const scans = ref<Job[]>([])
const status = ref<JobStatus>()
const offset = ref(0)
const pageSize = 20
const error = ref('')
const loading = ref(false)

async function load(nextOffset = 0) {
  loading.value = true
  error.value = ''
  try {
    scans.value = await get<Job[]>('/scans', { offset: nextOffset, limit: pageSize, status: status.value || undefined })
    offset.value = nextOffset
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    loading.value = false
  }
}

onMounted(() => load())
onMounted(loadOperations)
</script>

<template>
  <header class="page-header">
    <div><h1>扫描任务</h1><p class="subtitle">查看进度和后台执行记录。</p></div>
    <RouterLink class="el-button el-button--primary" to="/scans/new">新建扫描</RouterLink>
  </header>
  <section class="panel"><h2>AI 分析任务</h2><el-button @click="loadOperations">刷新</el-button>
    <el-table :data="operations" empty-text="暂无AI任务"><el-table-column label="任务"><template #default="{row}"><RouterLink :to="'/operations/'+row.id">{{ row.id }}</RouterLink></template></el-table-column><el-table-column label="阶段"><template #default="{row}">{{ row.state.phase === 3 ? '代码调查' : row.state.phase === 2 ? '威胁面分析' : '信息收集' }}</template></el-table-column><el-table-column label="状态"><template #default="{row}">{{ operationLabels[row.state.status] || row.state.status }}</template></el-table-column></el-table>
  </section>
  <section class="panel"><h2>独立规则扫描与历史任务</h2>
    <div class="controls">
      <el-select v-model="status" clearable placeholder="全部状态" aria-label="任务状态" @change="load()">
        <el-option v-for="(label, key) in jobLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-button :loading="loading" @click="load(offset)">刷新</el-button>
    </div>
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
    <el-table v-loading="loading" :data="scans" empty-text="暂无任务">
      <el-table-column label="项目" min-width="180">
        <template #default="{ row }"><RouterLink :to="'/scans/' + row.id">{{ row.project_name }}</RouterLink></template>
      </el-table-column>
      <el-table-column label="状态" min-width="100">
        <template #default="{ row }"><el-tag>{{ jobLabels[row.status as JobStatus] }}</el-tag></template>
      </el-table-column>
      <el-table-column label="进度" min-width="125">
        <template #default="{ row }"><el-progress :percentage="row.progress" /></template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
      </el-table-column>
    </el-table>
    <div class="actions pager">
      <el-button :disabled="!offset || loading" @click="load(offset - pageSize)">上一页</el-button>
      <el-button :disabled="scans.length < pageSize || loading" @click="load(offset + pageSize)">下一页</el-button>
    </div>
  </section>
</template>
