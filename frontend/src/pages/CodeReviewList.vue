<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { Plus, RefreshCw } from '@lucide/vue'
import { errorMessage, formatTime, get } from '../api'
import { stages, states, type JobSummary } from '../code-review-api'
const route = useRoute()
const jobs = ref<JobSummary[]>([])
const loading = ref(false)
const error = ref('')
const offset = ref(0)
const search = ref(typeof route.query.q === 'string' ? route.query.q : '')
let timer:ReturnType<typeof setTimeout>
let request=0
watch([search,()=>route.path], () => {
  clearTimeout(timer)
  offset.value=0
  timer=setTimeout(load,250)
})
onUnmounted(()=>clearTimeout(timer))
watch(() => route.query.q, value => { search.value = typeof value === 'string' ? value : '' })
async function load() {
  const id = ++request
  loading.value = true
  error.value = ''
  try {
    const result = await get<JobSummary[]>('/code-review/jobs', {offset:offset.value,q:search.value,terminal:route.path==='/reviews'})
    if(id===request) jobs.value=result
  }
  catch (e) { if(id===request) error.value = errorMessage(e) }
  finally { if(id===request) loading.value = false }
}
async function page(delta: number) { offset.value = Math.max(0, offset.value + delta); await load() }
onMounted(load)
</script>

<template>
  <header class="page-header">
    <h1>{{ route.path === '/reviews' ? '审核与报告' : 'CodeAgent 审阅任务' }}</h1>
    <RouterLink to="/scans/new" class="review-link"><Plus :size="16"/> 新建任务</RouterLink>
  </header>
  <section class="panel review-list">
    <div class="toolbar">
      <el-input v-model="search" placeholder="搜索全部项目名称" maxlength="160" aria-label="筛选项目"/>
      <el-button :loading="loading" @click="load"><RefreshCw :size="15"/> 刷新</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false"/>
    <el-table v-loading="loading" :data="jobs" empty-text="本页没有符合条件的任务">
      <el-table-column label="项目" min-width="160"><template #default="{ row }"><RouterLink :to="'/code-reviews/' + row.id">{{ row.project }}</RouterLink></template></el-table-column>
      <el-table-column label="状态" min-width="120"><template #default="{ row }">{{ states[row.status] }}{{ row.simulation ? ' · 模拟' : '' }}</template></el-table-column>
      <el-table-column label="阶段" min-width="130"><template #default="{ row }">{{ stages[row.stage] }}</template></el-table-column>
      <el-table-column label="更新时间" min-width="175"><template #default="{ row }">{{ formatTime(new Date(row.updated * 1000).toISOString()) }}</template></el-table-column>
    </el-table>
    <div class="toolbar pager">
      <el-button :disabled="!offset || loading" @click="page(-50)">上一页</el-button>
      <el-button :disabled="jobs.length < 50 || loading" @click="page(50)">下一页</el-button>
      <RouterLink to="/history/scans">历史扫描与报告</RouterLink>
    </div>
  </section>
</template>
<style scoped>
.review-list{padding:20px}
.toolbar,.review-link{display:flex;align-items:center;gap:10px}
.toolbar .el-input{max-width:300px}
.pager{margin-top:16px;flex-wrap:wrap}
.pager a{margin-left:auto}
</style>
