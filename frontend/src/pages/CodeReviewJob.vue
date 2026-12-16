<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { access, errorMessage, get, post, projectReport } from '../api'
import ProjectReport from './ProjectReport.vue'
import ReviewRuntime from './ReviewRuntime.vue'
import { explain, coverageStates, outcomes, stages, states, type Control, type JobDetail, type PlannedModule, type ReviewFile, type ReviewPage } from '../code-review-api'

const route = useRoute()
const job = ref<JobDetail>()
const error = ref('')
const busy = ref(false)
const inFlight = ref(false)
const acknowledged = ref(false)
const architecture = ref('')
const notes = ref<Record<string, string>>({})
const vectors = ref<Record<string, string>>({})
const draft = ref<Control[]>([])
const filePage = ref<ReviewPage<ReviewFile>>({ items: [], has_more: false })
const modulePage = ref<ReviewPage<PlannedModule>>({ items: [], has_more: false })
const fileOffset = ref(0)
const moduleOffset = ref(0)
const fileFilter = ref('')
const showCoverage = ref(false)
const showModules = ref(false)
const rules = ref<{id: string; description: string}[]>([])
let nextId = 1
const endpoint = () => '/code-review/jobs/' + route.params.id
const sections: Record<string, string> = {
  summary: '概况', unknowns: '未知项', boundaries: '信任边界', assumptions: '假设',
  notes: '审阅安排', gaps: '补证项', themes: '复核重点', planned_modules: '已规划模块',
}
const completed = computed(() => ['completed', 'partial'].includes(job.value?.status || ''))
const isProject = computed(() => job.value?.mode === 'project')
const editable = computed(() => access.role !== 'reader')
const canReview = computed(() => !access.enabled || access.review)
const rank = ['deviation', 'uncertain', 'unavailable', 'conforms', 'simulated']
const rows = computed(() => [...(job.value?.controls || [])].sort((a, b) =>
  rank.indexOf(a.disposition) - rank.indexOf(b.disposition)))
function addControl() {
  draft.value.push({ id: 'C-' + nextId++, title: '', rule: '', requirement: '', scope: [{ path: '', start: 1, end: 1 }] })
}
async function loadCoverage(delta = 0) {
  const url = endpoint()
  const offset = Math.max(0, fileOffset.value + delta)
  try {
    const data = await get<ReviewPage<ReviewFile>>(url + '/coverage', { offset, status: fileFilter.value || undefined })
    if (url === endpoint()) { fileOffset.value = offset; filePage.value = data }
  } catch (e) { error.value = errorMessage(e) }
}
async function loadModules(delta = 0) {
  const url = endpoint()
  const offset = Math.max(0, moduleOffset.value + delta)
  try {
    const data = await get<ReviewPage<PlannedModule>>(url + '/modules', { offset })
    if (url === endpoint()) { moduleOffset.value = offset; modulePage.value = data }
  } catch (e) { error.value = errorMessage(e) }
}
async function refresh() {
  if (inFlight.value) return
  const url = endpoint()
  inFlight.value = true
  try {
    const latest = await get<JobDetail>(url)
    if (url !== endpoint()) return
    const changed = latest.updated !== job.value?.updated || latest.status !== job.value?.status
    job.value = latest
    if (changed && isProject.value) {
      if (showCoverage.value) await loadCoverage()
      if (showModules.value) await loadModules()
    }
  } catch (e) { if (url === endpoint()) error.value = errorMessage(e) }
  finally { inFlight.value = false }
}
async function action(suffix: string, payload: unknown = {}) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const target = endpoint()
    await post(target + suffix, payload)
    while (inFlight.value && target === endpoint()) await new Promise(resolve=>setTimeout(resolve,50))
    if (target === endpoint()) await refresh()
  }
  catch (e) { error.value = errorMessage(e) }
  finally { busy.value = false }
}
function decide(id: string, verdict: string) {
  const vector = vectors.value[id]
  return action('/controls/' + id + '/reviews', {
    verdict, note: notes.value[id], ...(verdict === 'confirmed' && vector ? { cvss_vector: vector } : {}),
  })
}
function sendScope() {
  if (!acknowledged.value || !draft.value.length) return
  return action('/scope', {
    disclosures_authorized: true, architecture: architecture.value.trim() || null,
    controls: draft.value.map(c => ({ ...c, rule: c.rule.trim().toUpperCase() })),
  })
}
async function exportJson() {
  try {
    const blob = isProject.value && job.value
      ? await projectReport(job.value.id)
      : new Blob([JSON.stringify(job.value, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'code-review-' + job.value?.id + '.json'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch (e) { error.value = errorMessage(e) }
}
let timer: ReturnType<typeof setInterval>
onMounted(() => {
  void refresh()
  get<{id: string; description: string}[]>('/code-review/rules').then(value => { rules.value = value }).catch(() => {})
  timer = setInterval(() => {
    if (!job.value || ['queued','running','awaiting_scope'].includes(job.value.status)) void refresh()
  }, 2500)
})
onUnmounted(() => clearInterval(timer))
watch(() => route.params.id, () => {
  job.value = undefined
  error.value = ''
  fileOffset.value = moduleOffset.value = 0
  filePage.value = { items: [], has_more: false }
  modulePage.value = { items: [], has_more: false }
  notes.value = {}
  showCoverage.value = showModules.value = false
  void refresh()
})
addControl()
</script>

<template>
  <el-alert v-if="error" :title="error" type="error" @close="error = ''"/>
  <template v-if="job">
    <header class="page-header">
      <div><h1>{{ job.project }}</h1><p>{{ states[job.status] }} · {{ job.simulation ? '模拟' : 'CodeAgent' }}</p></div>
      <RouterLink to="/scans">返回任务列表</RouterLink>
    </header>
    <section class="panel workflow-panel">
      <nav class="review-stages" aria-label="审阅阶段">
        <span v-for="step in job.stages" :key="step" :class="{ active: job.stage === step }">{{ stages[step] }}</span>
      </nav>
      <p v-if="job.inventory">{{ job.inventory.file_count }} 个归档内文件 · {{ job.receipts }} 份已入账模型回执</p>
      <p v-if="job.error" role="alert">执行异常 {{ explain(job.error) }}</p>
      <el-button v-if="editable && ['awaiting_scope', 'queued', 'running'].includes(job.status)" :disabled="busy" @click="action('/cancel')">取消任务</el-button>
      <el-button v-if="editable && ['cancelled', 'failed', 'interrupted'].includes(job.status)" :disabled="busy" @click="action('/resume')">从检查点恢复</el-button>
    </section>

    <ReviewRuntime :key="job.id" :job="job" :busy="busy" @recover="action"/>
    <ProjectReport v-if="isProject && (completed || ['assess','challenge','reflection','report'].includes(job.stage))" :key="'report-'+job.id" :job="job" @download="exportJson"/>
    <section v-if="job.status === 'awaiting_scope' && editable" class="panel workflow-panel">
      <h2>指定审阅范围</h2>
      <p>填写要复核的既有问题或控制要求。路径相对 ZIP 根目录，行号包含起止行。</p>
      <form @submit.prevent="sendScope">
        <datalist id="review-rule-list">
          <option v-for="rule in rules" :key="rule.id" :value="rule.id">{{ rule.description }}</option>
        </datalist>
        <label class="task-field">架构与部署约定 <textarea v-model="architecture" maxlength="480" rows="2"/></label>
        <fieldset v-for="(control, i) in draft" :key="control.id">
          <legend>控制项 {{ i + 1 }}</legend>
          <div class="review-grid">
            <label class="task-field">标题 <input v-model.trim="control.title" required maxlength="120"></label>
            <label class="task-field">SKILL 条款 <input v-model.trim="control.rule" required maxlength="24" placeholder="SC-WEB-01" list="review-rule-list"></label>
          </div>
          <label class="task-field">要求 <textarea v-model.trim="control.requirement" required maxlength="480" rows="2"/></label>
          <div class="spans" v-for="(span, j) in control.scope" :key="j">
            <label class="task-field">文件路径 <input v-model.trim="span.path" required maxlength="512"></label>
            <label class="task-field">起始行 <input v-model.number="span.start" type="number" required min="1"></label>
            <label class="task-field">结束行 <input v-model.number="span.end" type="number" required :min="span.start" :max="span.start + 119"></label>
            <el-button v-if="control.scope.length > 1" @click="control.scope.splice(j, 1)">移除片段</el-button>
          </div>
          <el-button v-if="control.scope.length < 4" @click="control.scope.push({ path: '', start: 1, end: 1 })">添加片段</el-button>
          <el-button v-if="draft.length > 1" @click="draft.splice(i, 1)">移除控制项</el-button>
        </fieldset>
        <el-button v-if="draft.length < 12" @click="addControl">添加控制项</el-button>
        <p><el-checkbox v-model="acknowledged">已授权将这些片段和所填材料提交给企业模型</el-checkbox></p>
        <el-button type="primary" native-type="submit" :loading="busy" :disabled="!acknowledged">启动审阅</el-button>
      </form>
    </section>

    <section class="panel workflow-panel" v-if="Object.keys(job.documents).length">
      <h2>阶段产物</h2>
      <details v-for="(doc, step) of job.documents" :key="step">
        <summary>{{ stages[step] }}</summary>
        <template v-for="(value, key) of doc" :key="key">
          <div v-if="(Array.isArray(value) && value.length) || typeof value === 'number' || typeof value === 'string'">
            <b>{{ sections[key] || key }}</b>
            <ul v-if="Array.isArray(value)"><li v-for="(entry, idx) of value" :key="idx">{{ entry }}</li></ul>
            <p v-else>{{ value }}</p>
          </div>
        </template>
      </details>
    </section>

    <section id="coverage" class="panel workflow-panel" v-if="isProject && job.coverage">
      <h2>覆盖与任务计划</h2>
      <p>{{ job.coverage.total_files }} 个文件。文件覆盖按初审全部片段统计。复核异常只影响问题状态。</p>
      <p class="review-stages">
        <span v-for="(count, status) of job.coverage.files" :key="status">
          {{ coverageStates[status] }} {{ count }} · {{ Math.round((job.coverage.bytes[status] || 0) / 1024) }} KiB
        </span>
      </p>
      <el-button @click="showCoverage = !showCoverage; showCoverage && loadCoverage()">文件覆盖清单</el-button>
      <el-button @click="showModules = !showModules; showModules && loadModules()">模块审阅计划</el-button>
      <div v-if="showCoverage">
        <label>状态 <select v-model="fileFilter" @change="fileOffset = 0; loadCoverage()">
          <option value="">全部</option><option v-for="(name, key) of coverageStates" :key="key" :value="key">{{ name }}</option>
        </select></label>
        <el-table :data="filePage.items">
          <el-table-column prop="path" label="文件" min-width="220"/>
          <el-table-column label="状态" min-width="100"><template #default="{ row }">{{ coverageStates[row.status] }}</template></el-table-column>
          <el-table-column prop="reason" label="处理说明" min-width="150"/>
        </el-table>
        <el-button :disabled="!fileOffset" @click="loadCoverage(-50)">上一页</el-button>
        <el-button :disabled="!filePage.has_more" @click="loadCoverage(50)">下一页</el-button>
      </div>
      <div v-if="showModules">
        <details v-for="item of modulePage.items" :key="item.id">
          <summary>{{ item.label }} · {{ item.profile.files }} 文件</summary>
          <template v-if="item.plan"><p>{{ item.plan.reason }}</p><p>{{ item.plan.rules.join('、') }}</p></template>
          <p v-else>等待规划</p>
        </details>
        <el-button :disabled="!moduleOffset" @click="loadModules(-50)">上一页</el-button>
        <el-button :disabled="!modulePage.has_more" @click="loadModules(50)">下一页</el-button>
      </div>
    </section>

    <section id="compliance" class="panel workflow-panel" v-if="isProject && job.compliance">
      <h2>安全规范合规报告</h2>
      <p v-if="(job.knowledge?.security ?? job.knowledge?.enterprise)">安全规范 {{ job.knowledge?.security ?? job.knowledge?.enterprise }} · 计划和回执按片段计数。不适用、符合、待补证与提出问题分别统计，证据支持按问题计数。回执通过不等于人工确认。</p>
      <p v-else>计划、判读和缺口按工作项计数。复核意见按问题计数，技术中断单独列出。</p>
      <el-table :data="Object.entries(job.compliance).map(([rule, result]) => ({rule, ...result}))" empty-text="没有可统计的条款工作项">
        <el-table-column prop="rule" label="条款" min-width="168" fixed="left">
          <template #default="{ row }"><b>{{ row.rule }}</b><br>{{ job.knowledge?.titles?.[row.rule] }}</template>
        </el-table-column>
        <el-table-column prop="planned" label="已计划" min-width="85"/>
        <el-table-column prop="checked" :label="(job.knowledge?.security ?? job.knowledge?.enterprise)?'有回执':'已判读'" min-width="85"/>
        <template v-if="(job.knowledge?.security ?? job.knowledge?.enterprise)">
          <el-table-column label="不适用" min-width="85"><template #default="{ row }">{{ row.na || 0 }}</template></el-table-column>
          <el-table-column label="符合" min-width="75"><template #default="{ row }">{{ row.conforms || 0 }}</template></el-table-column>
          <el-table-column label="待补证" min-width="85"><template #default="{ row }">{{ row.missing || 0 }}</template></el-table-column>
          <el-table-column label="提出问题" min-width="92"><template #default="{ row }">{{ row.observed || 0 }}</template></el-table-column>
        </template>
        <el-table-column prop="gaps" label="条款缺口" min-width="85"/>
        <el-table-column prop="shared_gaps" label="共用缺口" min-width="92"/>
        <el-table-column prop="unchecked" label="未判读" min-width="84"/>
        <el-table-column label="证据支持" min-width="90"><template #default="{ row }">{{ row.deviations || 0 }}</template></el-table-column>
        <el-table-column label="材料不足" min-width="90"><template #default="{ row }">{{ row.uncertain || 0 }}</template></el-table-column>
        <el-table-column label="有反证" min-width="85"><template #default="{ row }">{{ row.disputed || 0 }}</template></el-table-column>
        <el-table-column label="复核受阻" min-width="90"><template #default="{ row }">{{ row.unfinished || 0 }}</template></el-table-column>
      </el-table>
    </section>
    <section id="report" class="panel workflow-panel" v-if="!isProject && rows.length">
      <div class="report-head"><h2>审阅报告</h2><el-button :disabled="isProject && !completed" @click="exportJson">导出 JSON</el-button></div>
      <p>{{ isProject ? '请结合覆盖清单、证据及复核意见做人工裁决。' : '覆盖范围以指定片段为准。' }}</p>
      <div class="report-row" v-for="row of rows" :key="row.id">
        <h3>{{ row.title }} <el-tag>{{ outcomes[row.disposition] }}</el-tag></h3>
        <p><strong>{{ row.rule }}</strong> · {{ row.requirement }}</p>
        <p v-if="row.assessment">{{ row.assessment.basis }}</p>
        <p v-if="row.assessment"><b>整改建议</b> {{ row.assessment.recommendation }}</p>
        <p v-if="row.assess_error || row.challenge_error">审阅缺口 {{ row.assess_error || row.challenge_error }}</p>
        <details v-if="row.assessment">
          <summary>依据、复核与证据</summary>
          <p>{{ row.assessment.limitation }}</p>
          <p v-if="row.challenge">{{ outcomes[row.challenge.verdict] }} · 置信度 {{ row.challenge.confidence }}/100　{{ row.challenge.counterpoint }}</p><p v-else-if="row.disposition==='conforms'">初审符合，无需复核。</p>
        </details>
        <details v-if="row.history.length">
          <summary>{{ outcomes[row.history.at(-1)!.verdict] }} · 查看审核记录</summary>
          <p v-for="(item, idx) of row.history" :key="idx">{{ item.reviewer }} · {{ outcomes[item.verdict] }} · {{ item.note }}<small v-if="item.rating"> · CVSS {{ item.rating.score }} · {{ item.rating.vector }}</small></p>
        </details>
        <div v-if="completed && canReview && !job.simulation && ['deviation','uncertain'].includes(row.disposition)" class="review-actions">
          <label class="task-field">审核备注 <input v-model.trim="notes[row.id]" maxlength="480"></label>
          <el-button v-for="verdict of ['confirmed','false_positive','needs_info','pending']" :key="verdict" :disabled="busy || !notes[row.id]" @click="decide(row.id, verdict)">{{ outcomes[verdict] }}</el-button>
        </div>
      </div>
    </section>
  </template>
  <el-skeleton v-else-if="!error" :rows="4" animated/>
</template>

<style scoped>
.workflow-panel{padding:20px;margin-block:15px;overflow-wrap:anywhere}
.review-stages,.review-actions,.report-head{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.report-head{justify-content:space-between}
.review-stages span{padding:6px 9px;border-radius:5px;background:var(--tint);font-size:13px}
.review-stages .active{background:var(--active);color:var(--primary);font-weight:600}
.task-field{display:grid;gap:5px;min-width:0}
.task-field :is(input,textarea){width:100%;border:1px solid var(--border);background:var(--tint);color:inherit;border-radius:5px;padding:7px;font:inherit}
fieldset{border:1px solid var(--border);border-radius:8px;margin:12px 0;padding:12px}
.review-grid,.spans{display:grid;grid-template-columns:2fr 1fr;gap:10px;margin-bottom:10px}
.spans{grid-template-columns:minmax(120px,3fr) repeat(2,minmax(64px,1fr)) auto;align-items:end;margin-top:8px}
.report-row{border-top:1px solid var(--border);padding-block:12px}
details{padding-block:7px}
.report-row pre{max-width:100%;white-space:pre-wrap;overflow-wrap:anywhere}
summary{cursor:pointer}
@media(max-width:660px){.spans,.review-grid{grid-template-columns:1fr}}
</style>
