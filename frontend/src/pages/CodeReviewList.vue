<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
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
const entries = computed(() => jobs.value.filter(job => (
  (!search.value || job.project.toLowerCase().includes(search.value.toLowerCase())) &&
  (route.path !== '/reviews' || ['completed', 'partial'].includes(job.status))
)))
watch(() => route.query.q, value => { search.value = typeof value === 'string' ? value : '' })
async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try { jobs.value = await get<JobSummary[]>('/code-review/jobs', { offset: offset.value }) }
  catch (e) { error.value = errorMessage(e) }
  finally { loading.value = false }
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
      <el-input v-model="search" placeholder="筛选本页的项目名称" aria-label="筛选项目"/>
      <el-button :loading="loading" @click="load"><RefreshCw :size="15"/> 刷新</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false"/>
    <el-table v-loading="loading" :data="entries" empty-text="本页没有符合条件的任务">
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
