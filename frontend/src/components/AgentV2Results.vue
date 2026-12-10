<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, get, severityLabels } from '../api'

interface Card {id: string; group: string; group_label: string; title: string; summary: string; recommendation: string; category: string; severity: string; cvss: {score: number; vector: string} | null; confidence: number; file_path: string | null; line: number | null; finding_id: string | null; challenge_label: string; localized: boolean; investigation_count: number}
interface Page {counts: Record<string,number>; total: number; offset: number; items: Card[]}
interface Detail {view: Card; original: {title:string; rationale:string; recommendation:string; preconditions:string[]; security_controls:string[]}; evidence: {id:string; source:{file_path:string; line:number; excerpt:string}}[]; challenge: {rationale:string; recommendation:string; counterexamples:{scenario:string; rationale:string}[]} | null}
const props = defineProps<{runId:string; status:string}>()
const labels: Record<string,string> = {risk:'风险清单',confirmed:'人工已确认',pending:'待人工审核',needs_context:'待补充证据',no_issue:'未发现安全问题的记录',false_positive:'人工误报',simulation:'模拟记录'}
const group = ref('risk'), search = ref(''), page = ref<Page>({counts:{},total:0,offset:0,items:[]})
const details = ref<Record<string,Detail>>({}), detailLoading = ref<Record<string,boolean>>({})
const loading = ref(false), error = ref('')
let generation=0, request=0, disposed=false, timer:ReturnType<typeof setTimeout>|undefined
async function load(offset=page.value.offset) {
  clearTimeout(timer)
  const stamp=generation, serial=++request
  loading.value=true
  try {
    const result=await get<Page>('/agent-v2/runs/'+props.runId+'/results',{group:group.value,q:search.value.trim(),offset,limit:20})
    if(disposed||stamp!==generation||serial!==request)return
    page.value=result;error.value=''
  }catch(cause){if(stamp===generation&&serial===request)error.value=errorMessage(cause)}
  finally{if(!disposed&&stamp===generation&&serial===request){loading.value=false;if(['queued','running'].includes(props.status))timer=setTimeout(()=>void load(),5000)}}
}
function select(value:string){group.value=value;void load(0)}
async function expand(event:Event,id:string){
  if(!(event.target as HTMLDetailsElement).open||details.value[id]||detailLoading.value[id])return
  const stamp=generation;detailLoading.value[id]=true
  try{const value=await get<Detail>('/agent-v2/runs/'+props.runId+'/results/'+id);if(stamp===generation&&!disposed)details.value[id]=value}
  catch(cause){if(stamp===generation)error.value=errorMessage(cause)}
  finally{if(stamp===generation)detailLoading.value[id]=false}
}
watch(()=>props.runId,()=>{generation++;clearTimeout(timer);page.value={counts:{},total:0,offset:0,items:[]};details.value={};detailLoading.value={};group.value='risk';search.value='';void load(0)},{immediate:true})
watch(()=>props.status,()=>void load())
onBeforeUnmount(()=>{disposed=true;generation++;clearTimeout(timer)})
</script>

<template>
  <section class="result-panel" aria-label="分组审计结果">
    <h3>审计结果 · 先看风险，再看证据</h3>
    <div class="result-tabs"><button v-for="(label,key) in labels" :key="key" type="button" :class="{active:group===key}" :aria-pressed="group===key" @click="select(key)">{{ label }} <b>{{ page.counts[key]??0 }}</b></button></div>
    <p class="subtitle">风险候选、待补证、未发现问题的调查记录分别统计。执行失败见上方异常汇总；只有人工操作才能确认漏洞或标记误报。</p>
    <form class="controls" @submit.prevent="load(0)"><el-input v-model="search" maxlength="120" placeholder="搜索中文标题、摘要或文件" aria-label="搜索审计结果"/><el-button native-type="submit" :loading="loading">搜索</el-button></form>
    <el-alert v-if="error" type="error" :title="error" :closable="false"/>
    <p v-if="!page.items.length&&!loading">当前分组没有记录。{{ group==='risk'?'请同时检查待补证项和覆盖缺口；空风险清单不证明项目安全。':'' }}</p>
    <article v-for="item in page.items" :id="'claim-'+item.id" :key="item.id" class="result-card" :class="item.group">
      <header><el-tag v-if="item.cvss" :type="['critical','high'].includes(item.severity)?'danger':'warning'">{{ severityLabels[item.severity as keyof typeof severityLabels]??item.severity }} · {{ item.cvss.score }}</el-tag><el-tag>{{ item.group_label }}</el-tag><span class="subtitle">{{ item.challenge_label }}</span></header>
      <h4>{{ item.title }}</h4><p class="result-summary">{{ item.summary }}</p>
      <p class="location">{{ item.file_path }}:{{ item.line }} · {{ item.category }}</p>
      <p v-if="item.investigation_count>1" class="subtitle">同一发现关联 {{ item.investigation_count }} 次调查，已合并展示；原始记录与多路径证据保留。</p>
      <p v-if="!item.localized" class="subtitle">历史原文尚未完成中文转换。可在下方重新生成中文报告，当前先显示中文分类摘要。</p>
      <RouterLink v-if="item.finding_id" class="el-button el-button--primary" :to="'/findings/'+item.finding_id">查看漏洞与人工审核</RouterLink>
      <details @toggle="expand($event,item.id)"><summary>展开代码证据、修复建议和原始调查</summary>
        <p v-if="detailLoading[item.id]">正在加载详情…</p>
        <template v-if="details[item.id]">
          <p><strong>修复建议：</strong>{{ details[item.id]!.view.recommendation }}</p>
          <p v-if="item.cvss">CVSS 3.1 {{ item.cvss.vector }}</p>
          <div v-for="evidence in details[item.id]!.evidence" :key="evidence.id"><p class="location">{{ evidence.source.file_path }}:{{ evidence.source.line }}</p><pre class="code">{{ evidence.source.excerpt }}</pre></div>
          <details><summary>原始模型结论（可能为英文，保留供追溯）</summary><p>{{ details[item.id]!.original.title }}</p><p>{{ details[item.id]!.original.rationale }}</p><p>攻击前提：{{ details[item.id]!.original.preconditions.join('；') }}</p><p>安全控制：{{ details[item.id]!.original.security_controls.join('；') }}</p><p>原始修复建议：{{ details[item.id]!.original.recommendation }}</p></details>
          <details v-if="details[item.id]!.challenge"><summary>独立挑战依据与反例</summary><p>{{ details[item.id]!.challenge!.rationale }}</p><p v-for="(example,index) in details[item.id]!.challenge!.counterexamples" :key="index">{{ example.scenario }} · {{ example.rationale }}</p></details>
        </template>
      </details>
    </article>
    <div class="actions"><span>本分组 {{ page.total }} 条</span><el-button :disabled="loading||!page.offset" @click="load(Math.max(0,page.offset-20))">上一页</el-button><el-button :disabled="loading||page.offset+page.items.length>=page.total" @click="load(page.offset+20)">下一页</el-button></div>
  </section>
</template>

<style scoped>
.result-panel{margin:24px 0}.result-tabs{display:flex;flex-wrap:wrap;gap:8px}.result-tabs button{border:1px solid #dcdfe6;border-radius:6px;background:#fff;padding:10px 12px;cursor:pointer;color:#303133}.result-tabs .active{background:#ecf5ff;border-color:#409eff;color:#245dc4}.result-card{padding:18px;margin:14px 0;border:1px solid #dce3ed;border-left:4px solid #409eff;border-radius:8px;overflow-wrap:anywhere}.result-card.pending{border-left-color:#e6a23c}.result-card.confirmed{border-left-color:#f56c6c}.result-card.no_issue,.result-card.false_positive{border-left-color:#909399}.result-card header{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.result-card h4{font-size:19px;margin:12px 0 8px}.result-summary{font-size:15px;line-height:1.8;margin:8px 0}.result-card details{margin-top:12px}summary{cursor:pointer;color:#245dc4}
</style>
