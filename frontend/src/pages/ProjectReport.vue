<script setup lang="ts">
import { ElPagination } from 'element-plus'
import { computed, reactive, ref, watch } from 'vue'
import { access, errorMessage, get, post } from '../api'
import { outcomes, buckets, natures, feedbacks, type JobDetail, type Distribution, type ReviewedControl, type ReviewPage } from '../code-review-api'
const props = defineProps<{job:JobDetail}>()
defineEmits<{download:[]}>()
const url = '/code-review/jobs/' + props.job.id
const final = computed(() => ['completed','partial'].includes(props.job.status))
const mayReview = computed(() => final.value && !props.job.simulation && (!access.enabled || access.review))
const page = ref<ReviewPage<ReviewedControl> & {distribution:Distribution;matched:number}>()
const counts = computed(() => page.value?.distribution)
const offset = ref(0)
const error = ref('')
const busy = ref(false)
const filters = reactive({bucket:'',manual:'',nature:'',q:'',group:''})
const choices = ['confirmed','false_positive','needs_info','pending']
const evidence = reactive<Record<string,Record<string,string>>>({})
const drafts = reactive<Record<string,{note:string;nature:string;feedback:string;vector:string;start:number}>>({})
let seq = 0
async function load(start = 0) {
  const stamp = ++seq
  error.value = ''
  try {
    const next = await get<NonNullable<typeof page.value>>(url+'/findings',{...filters,group:filters.group||undefined,offset:start})
    if(stamp !== seq) return
    if(start && !next.items.length) return void load(0)
    page.value = next
    offset.value = start
  } catch(e) { if(stamp === seq) error.value = errorMessage(e) }
}
watch([() => props.job.updated,() => props.job.status], () => load(offset.value), {immediate:true})
function reset(group='') {
  Object.assign(filters,{bucket:'',manual:'',nature:'',q:'',group})
  void load()
}
async function show(id:string) {
  if(evidence[id]) {delete evidence[id]; return}
  try { evidence[id] = await get<Record<string,string>>(url+'/findings/'+id+'/evidence') }
  catch(e) { error.value=errorMessage(e) }
}
function edit(id:string) {
  drafts[id] ??= {note:'',nature:'',feedback:'',vector:'',start:Date.now()}
}
async function decide(id:string,verdict:string) {
  const d = drafts[id]
  if(busy.value || !d?.note) return
  busy.value=true
  try {
    await post(url+'/controls/'+id+'/reviews',{
      verdict, note:d.note, nature:verdict==='confirmed' && d.nature || undefined,
      feedback:d.feedback||undefined, review_seconds:Math.min(86400,Math.max(0,Math.round((Date.now()-d.start)/1000))),
      cvss_vector:verdict==='confirmed' && d.vector || undefined,
    })
    delete drafts[id]
    await load(offset.value)
  } catch(e) {error.value=errorMessage(e)}
  finally {busy.value=false}
}
</script>

<template>
<section class="panel review-console" id="report">
  <div class="line"><h2>{{ final ? '审阅报告' : '阶段快照' }}</h2><span v-if="counts">{{ counts.total }} 条 · 明确标为漏洞 {{ counts.confirmed_security }} 条</span>
    <span class="spacer"/><el-button @click="load(offset)">刷新记录</el-button><el-button :disabled="!final" @click="$emit('download')">导出完整 JSON</el-button>
  </div>
  <p v-if="!final">当前只显示已入账的记录，报告完成后可以审核。</p>
  <el-alert v-if="error" :title="error" type="error" @close="error=''"/>
  <template v-if="counts && page">
    <p v-if="!counts.total">当前没有可列出的记录。请同时核对文件覆盖和工作项缺口。</p>
    <template v-else>
      <div class="totals">
        <button v-for="(name,key) in buckets" v-show="key!=='unknown'||counts.buckets[key]" :key="key"
                :aria-pressed="filters.bucket===key" @click="filters.bucket=filters.bucket===key?'':key;load()">
          {{ name }}<strong>{{ counts.buckets[key]||0 }}</strong>
        </button>
      </div>
      <p v-if="counts.unclassified_confirmations">另有 {{ counts.unclassified_confirmations }} 条已确认记录未明确性质，请核对后再统计漏洞数。</p>
      <div class="line"><span v-for="key of choices" :key="key">{{ outcomes[key] }} {{ counts.manual[key]||0 }}</span></div>
      <details class="soft" v-if="counts.common.length">
        <summary>相同条款与限制说明 · {{ counts.common.length }} 组{{ counts.more_groups?'（仅列前 50 组）':'' }}</summary>
        <p>分组只用于一起查看。每条记录仍需单独判定。</p>
        <button class="line list-item" v-for="group in counts.common" :key="group.sample" @click="reset(group.sample)">
          {{ group.rule }} · {{ group.count }} 条 · {{ group.limitation }}
        </button>
      </details>
      <details v-if="counts.timed_reviews||Object.keys(counts.feedback).length">
        <summary>人工反馈与耗时</summary>
        <p>最近一次决定有计时的共 {{ counts.timed_reviews }} 条。从点击审核至提交共 {{ counts.human_seconds }} 秒，含停留时间。</p>
        <span v-for="(n,k) in counts.feedback" :key="k">{{ feedbacks[k] }} {{ n }}　</span>
      </details>
      <form class="line filters" @submit.prevent="load()">
        <input v-model.trim="filters.q" type="search" class="filter-input" placeholder="查全部文件、类型、标题或条款" maxlength="160" aria-label="搜索记录">
        <select v-model="filters.manual" aria-label="人工决定" @change="load()"><option value="">全部人工状态</option>
          <option v-for="key of choices" :key="key" :value="key">{{ outcomes[key] }}</option>
        </select>
        <select v-model="filters.nature" aria-label="问题性质" @change="load()"><option value="">所有性质</option>
          <option v-for="(name,key) of natures" :key="key" :value="key">{{ name }}</option>
        </select>
        <el-button native-type="submit">搜索</el-button>
        <el-button @click="reset()">{{ filters.group?'退出分组':'清空筛选' }}</el-button>
      </form>
      <div class="line"><b>匹配 {{ page.matched }} 条</b><span class="spacer"/>
        <el-pagination v-if="page.matched>50" small :page-size="50" :current-page="offset/50+1" :total="page.matched" :pager-count="5"
                       layout="prev, pager, next, jumper" @current-change="(n:number)=>load((n-1)*50)"/>
      </div>
      <details class="soft" v-if="page.items.length"><summary>本页目录 · {{ page.items.length }} 条</summary>
        <p v-for="item of page.items" :key="item.id"><a :href="'#finding-'+item.id">{{ item.display_title }}</a></p>
      </details>
      <article v-for="row of page.items" :key="row.id" class="list-item" :id="'finding-'+row.id">
        <div class="line">
          <span class="chip" :class="row.bucket">{{ buckets[row.bucket||'unknown'] }}</span>
          <span>{{ row.rule }}</span><span class="spacer"/><b>{{ outcomes[row.history.at(-1)?.verdict||'pending'] }}</b>
        </div>
        <h3>{{ row.display_title }}</h3>
        <template v-if="row.assessment">
          <p>{{ row.assessment.basis }}</p>
          <p v-if="row.bucket!=='deviation'"><b>还需确认　</b>{{ row.assessment.limitation }}</p>
          <p><b>建议　</b>{{ row.assessment.recommendation }}</p>
          <details>
            <summary>判读依据、复核意见与引用</summary>
            <p>{{ row.requirement }} · 初判 {{ outcomes[row.assessment.verdict] || row.assessment.verdict }}</p>
            <p v-if="row.partial_scope">主文件为节选，当前工作项只含第 {{ row.scope[0].start }}–{{ row.scope[0].end }} 行。</p>
            <p v-if="row.auxiliary_excerpts">另有 {{ row.auxiliary_excerpts }} 份辅助节选，引用位置已经核对，关联性仍需人工检查。</p>
            <p>结论边界　{{ row.assessment.limitation }}</p>
            <p v-if="row.receipt && row.challenge">独立复核　{{ row.challenge.counterpoint }}</p>
            <p v-else>没有可核实的独立复核意见。</p>
            <p v-if="row.before_recovery">已重新复核。原记录请见完整导出。</p>
            <p v-if="row.assessment.related_note">关联说明　{{ row.assessment.related_note }}</p>
            <el-button @click="show(row.id)">{{ evidence[row.id]?'收起源码':'加载引用源码' }}</el-button>
            <p v-for="(ref,key) of row.evidence" :key="key">
              {{ row.location?.primary_refs.includes(key)?'初审主文件':key.startsWith('C')?'补充材料 · 关联需核对':'其他引用' }} · {{ ref.path }}:{{ ref.line }}
              <code v-if="evidence[row.id]">{{ evidence[row.id][key] }}</code>
            </p>
          </details>
        </template>
        <details v-if="row.history.length"><summary>审核历史 · {{ row.history.length }}</summary>
          <p v-for="(h,i) of row.history" :key="i">{{ new Date(h.created*1000).toLocaleString() }} · {{ h.reviewer }} · {{ outcomes[h.verdict] }}
            {{ h.nature?natures[h.nature]:'' }} {{ h.note }} {{ h.feedback?feedbacks[h.feedback]:'' }}
            <span v-if="h.rating">CVSS {{ h.rating.score }} · {{ h.rating.vector }}</span></p>
        </details>
        <div v-if="mayReview && ['deviation','uncertain'].includes(row.disposition)" class="line">
          <el-button v-if="!drafts[row.id]" type="primary" plain @click="edit(row.id)">人工审核</el-button>
          <div class="soft" v-else>
            <div class="line">
              <input class="filter-input" v-model.trim="drafts[row.id].note" aria-label="审核备注" placeholder="审核备注（必填）" maxlength="480">
              <select v-model="drafts[row.id].nature" aria-label="确认性质"><option value="">确认性质（选填）</option><option v-for="key in ['vulnerability','standard','functional','unknown']" :value="key" :key="key">{{ natures[key] }}</option></select>
              <select v-model="drafts[row.id].feedback" aria-label="评价复核"><option value="">复核帮助（选填）</option><option v-for="(text,key) in feedbacks" :key="key" :value="key">{{ text }}</option></select>
              <input v-model.trim="drafts[row.id].vector" placeholder="确认时可填 CVSS 3.1 向量" aria-label="CVSS" maxlength="100">
            </div>
            <div class="line filters">
              <el-button v-for="v in choices" :key="v" :disabled="busy||!drafts[row.id].note" @click="decide(row.id,v)">{{ v==='pending'?'重开':outcomes[v] }}</el-button>
              <el-button @click="delete drafts[row.id]" :disabled="busy">放弃编辑</el-button>
            </div>
          </div>
        </div>
      </article>
      <a href="#report" v-if="page.items.length">返回报告目录</a>
    </template>
  </template>
</section>
</template>
<style scoped>
.totals{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0}
.totals button{padding:14px;border:1px solid var(--border);border-radius:10px;text-align:left;background:var(--tint)}
.totals strong{display:block;font-size:23px;margin-top:5px}
.totals button[aria-pressed=true],.totals button:hover{border-color:var(--primary);color:var(--primary);background:var(--active)}
.filters{margin:15px 0}
details,.list-item{margin-block:10px;scroll-margin-top:90px}
summary,button{cursor:pointer}
button{color:inherit}
.chip{background:var(--tint);padding:4px 9px;border-radius:6px}
.deviation,.disputed{color:var(--warn)}
code{display:block;white-space:pre-wrap;background:var(--tint);padding:8px}
h3{font-size:16px;line-height:1.6}
</style>
