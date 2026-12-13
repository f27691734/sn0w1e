<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { access, errorMessage, formatTime, get, jobLabels, type Job, type JobStatus } from '../api'

import { operationLabels, type Operation } from '../security-agent-api'
const legacy = ['local','admin'].includes(access.role)
const operations = ref<Array<{id:string;project_name:string;created_at:string;state:Operation}>>([])
const query = ref('')
const filter = ref('')
const page = ref(0)
const more = ref(false)
let serial = 0
async function loadOperations(index=0) {
  const request = ++serial
  try {
    const rows = await get<typeof operations.value>('/security-agent/operations',
      {q:query.value.trim(),status:filter.value || '',offset:index*20,limit:21})
    if (request!==serial) return
    operations.value=rows.slice(0,20)
    more.value=rows.length>20
    page.value=index
    error.value=''
  } catch(cause) { if(request===serial) error.value=errorMessage(cause) }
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

onMounted(() => {if(legacy) void load()})
onMounted(() => void loadOperations())
</script>

<template>
  <header class="page-header">
    <div><h1>扫描任务</h1><p class="subtitle">查看进度和后台执行记录。</p></div>
    <RouterLink v-if="access.role!=='reader'" class="el-button el-button--primary" to="/scans/new">新建扫描</RouterLink>
  </header>
  <section class="panel"><h2>AI 分析任务</h2><div class="controls">
      <el-input v-model="query" clearable maxlength="120" placeholder="项目名或任务 ID" @keyup.enter="loadOperations()"/>
      <el-select v-model="filter" clearable placeholder="全部状态" @change="loadOperations()">
        <el-option v-for="(label,key) in operationLabels" :key="key" :value="key" :label="label"/>
      </el-select>
      <el-button @click="loadOperations()">查询</el-button>
    </div>
    <el-alert v-if="error" type="error" :title="error"/>
    <el-table :data="operations" empty-text="暂无AI任务"><el-table-column label="项目" min-width="250"><template #default="{row}"><RouterLink :to="'/operations/'+row.id"><strong>{{ row.project_name }}</strong></RouterLink><div class="location">{{ row.id }}</div></template></el-table-column>
    <el-table-column label="创建时间" min-width="170"><template #default="{row}">{{ new Date(row.created_at).toLocaleString() }}</template></el-table-column>
    <el-table-column label="模型" min-width="160"><template #default="{row}">{{ row.state.identity.simulation?'模拟': row.state.identity.model }}</template></el-table-column><el-table-column label="阶段"><template #default="{row}">{{ row.state.phase === 3 ? '代码调查' : row.state.phase === 2 ? '威胁面分析' : '信息收集' }}</template></el-table-column><el-table-column label="状态"><template #default="{row}">{{ operationLabels[row.state.status] || row.state.status }}</template></el-table-column></el-table>
    <div class="actions pager"><el-button :disabled="page===0" @click="loadOperations(page-1)">上一页</el-button>第 {{ page+1 }} 页<el-button :disabled="!more" @click="loadOperations(page+1)">下一页</el-button></div>
  </section>
  <section v-if="legacy" class="panel"><h2>独立规则扫描与历史任务</h2>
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
