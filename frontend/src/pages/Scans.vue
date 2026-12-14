<script setup lang="ts">
import { Plus, Search, RefreshCw } from '@lucide/vue'
import TaskRows from '../components/TaskRows.vue'
import { useRoute } from 'vue-router'
import { onMounted, ref } from 'vue'
import { access, errorMessage, formatTime, get, jobLabels, type Job, type JobStatus } from '../api'

import { operationLabels, type Operation } from '../security-agent-api'
const legacy = ['local','admin'].includes(access.role)
const operations = ref<Array<{id:string;project_name:string;created_at:string;state:Operation}>>([])
const route=useRoute()
const query = ref(String(route.query.q||'').slice(0,120))
const review=route.path==='/reviews'
const filter = ref(review?'phase_3_completed':String(route.query.status||''))
const archive=ref(false)
const waiting=ref(false)
const aiError=ref('')
const page = ref(0)
const more = ref(false)
let serial = 0
async function loadOperations(index=0) {
  waiting.value=true
  const request = ++serial
  try {
    const rows = await get<typeof operations.value>('/security-agent/operations',
      {q:query.value.trim(),status:filter.value || '',offset:index*20,limit:21})
    if (request!==serial) return
    operations.value=rows.slice(0,20)
    more.value=rows.length>20
    page.value=index
    aiError.value=''
  } catch(cause) { if(request===serial) aiError.value=errorMessage(cause) }
  finally { if(request===serial)waiting.value=false }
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


onMounted(() => void loadOperations())
</script>

<template>
  <header class="page-header">
    <div><h1>{{ review?'审核与报告':'扫描任务' }}</h1>
      <p v-if="review" class="subtitle">选择已完成代码调查的任务，查看风险候选与人工审核结果。</p>
    </div>
    <RouterLink v-if="access.role!=='reader'" class="primary" to="/scans/new"><Plus/>新建扫描</RouterLink>
  </header>
  <div v-if="legacy && !review" class="tabs">
    <button :class="{on:!archive}" @click="archive=false">AI 分析任务</button>
    <button :class="{on:archive}" @click="archive=true;load()">历史规则扫描</button>
  </div>
  <section v-if="!archive" class="panel">
    <div v-if="review" class="tabs">
      <button v-for="(label,key) in {phase_3_completed:'已完成',phase_3_completed_with_gaps:'完成 · 有覆盖缺口'}" :key="key" :class="{on:filter===key}" @click="filter=key;loadOperations()">{{ label }}</button>
    </div>
    <form class="controls" @submit.prevent="loadOperations()">
      <el-input v-model="query" clearable maxlength="120" aria-label="项目名或任务 ID" placeholder="项目名或任务 ID" @clear="loadOperations()">
        <template #prefix><Search :size="16"/></template>
      </el-input>
      <el-select v-if="!review" v-model="filter" clearable placeholder="全部状态" aria-label="全部状态" @change="loadOperations()">
        <el-option v-for="(label,key) in operationLabels" :key="key" :value="key" :label="label"/>
      </el-select>
      <el-button native-type="submit" type="primary">查询</el-button>
      <el-button style="margin-left:auto" :loading="waiting" @click="loadOperations(page)"><RefreshCw/>刷新</el-button>
    </form>
    <el-alert v-if="aiError" type="error" :title="aiError"/>
    <TaskRows v-if="!aiError" v-loading="waiting" :rows="operations" :report="review">{{ review?'没有匹配的已完成任务':'暂无匹配的任务' }}</TaskRows>
    <div class="actions pager"><el-button :disabled="page===0" @click="loadOperations(page-1)">上一页</el-button>第 {{ page+1 }} 页<el-button :disabled="!more" @click="loadOperations(page+1)">下一页</el-button></div>
  </section>
  <section v-if="legacy && archive" class="panel"><h2>独立规则扫描与历史任务</h2>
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
        <template #default="{ row }"><span class="badge" :class="row.status">{{ jobLabels[row.status as JobStatus] }}</span></template>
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
