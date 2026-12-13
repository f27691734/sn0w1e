<script setup lang="ts">
import { ref, watch } from 'vue'
import { errorMessage, get, post, reviewLabels, severityLabels, type ReviewStatus, type Severity } from '../api'
const props=defineProps<{id:string;status:string}>()
const emit=defineEmits<{select:[id:string]}>()
interface Item {
  id:string; title:string; summary:string; severity:Severity; confidence:number; type:string
  review:ReviewStatus; revision:number; classification:string
  location:{path:string;start_line:number;end_line:number}
  history:Array<{revision:number;verdict:ReviewStatus;note:string;operator:string;created_at:string}>
}
interface Report {
  operation_id:string; snapshot_id:string; phase:number; status:string; finished:boolean
  simulation:boolean; warnings:string[]; error_code:string|null; can_review:boolean
  tasks:Array<{phase:number;total:number;complete:number;failed:number;status:string}>
  items:Item[]; total:number;next_cursor:number|null; review_counts:Record<string,number>
  checks:Record<string,Record<string,number>>
}
const categories:Record<string,string>={identity:'身份与权限',injection:'输入处理',file_parser:'文件与解析',integer_binary:'整数与二进制',execution:'执行边界',network:'网络访问',framework:'框架配置',browser:'浏览器',state_async:'状态与异步',concurrency_lifetime:'并发与生命周期',cryptography:'密码学',memory:'内存',resource_dos:'资源限制',supply_chain:'供应链',information_leak:'信息保护'}
const classes:Record<string,string>={confirmed_vulnerability:'高置信候选',high_confidence_vulnerability:'高置信候选',potential_vulnerability:'潜在风险',security_weakness:'安全弱点',unknown:'待核实'}
const report=ref<Report>()
const cursor=ref(0)
const query=ref('')
const severity=ref('')
const verdict=ref('')
const note=ref('')
const selected=ref<Item>()
const nextVerdict=ref<ReviewStatus>()
const error=ref('')
const saving=ref(false)
const exporting=ref(false)
const prefix='/security-agent/operations/'+props.id
let request=0
async function load(offset=0){
  const ticket=++request
  try{
    const data=await get<Report>(prefix+'/report',{cursor:offset,q:query.value.trim(),severity:severity.value||undefined,verdict:verdict.value||undefined})
    if(ticket!==request)return
    if(!data.items.length && offset>0){await load();return}
    report.value=data
    cursor.value=offset
    selected.value=undefined
    error.value=''
  }catch(e){if(ticket===request)error.value=errorMessage(e)}
}
watch(()=>props.status,()=>void load(),{immediate:true})
function edit(row:Item){
  selected.value=row
  note.value=''
  nextVerdict.value=undefined
}
async function save(){
  if(!selected.value || !note.value.trim() || !nextVerdict.value || saving.value)return
  saving.value=true
  try{
    await post(prefix+'/candidates/'+selected.value.id+'/reviews',{note:note.value.trim(),verdict:nextVerdict.value,revision:selected.value.revision})
    await load(cursor.value)
  }catch(e){error.value=errorMessage(e)}
  finally{saving.value=false}
}
async function download(kind:'confirmed'|'checks'|'progress'){
  exporting.value=true
  try{
    const first=await get<Report>(prefix+'/report',{verdict:'confirmed',limit:100})
    const {items,checks,can_review,next_cursor,total,...base}=first
    let next=next_cursor
    if(kind==='confirmed'){
      while(next!==null){
        const page=await get<Report>(prefix+'/report',{verdict:'confirmed',cursor:next,limit:100})
        if(page.total!==total || page.status!==first.status || (page.next_cursor!==null && page.next_cursor<=next))throw new Error('审核结果已变化，请刷新后重新导出')
        items.push(...page.items)
        next=page.next_cursor
      }
      if(new Set(items.map(r=>r.id)).size!==total)throw new Error('审核结果已变化，请刷新后重新导出')
    }
    const title={confirmed:'人工确认漏洞',checks:'基础检查记录',progress:'阶段进度'}[kind]
    const data={...base,title,generated_at:new Date().toISOString(),...(kind==='confirmed'?{items}:kind==='checks'?{checks,scope:'按已完成片段统计，已检查不等于合规。'}:{})}
    const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}))
    const link=document.createElement('a')
    link.href=url
    link.download=title+'-'+props.id+'.json'
    link.click()
    setTimeout(()=>URL.revokeObjectURL(url),2000)
  }catch(e){error.value=errorMessage(e)}finally{exporting.value=false}
}
</script>
<template>
  <section class="panel" id="report">
    <div class="actions"><h2>审核与报告</h2><el-button @click="load(cursor)">刷新报告</el-button>
      <el-button :disabled="exporting" @click="download('progress')">导出进度 JSON</el-button>
    </div>
    <el-alert v-if="error" type="error" :title="error" :closable="false"/>
    <template v-if="report">
      <p v-for="w in report.warnings" :key="w" class="subtitle">{{ w }}</p>
      <div class="actions"><span v-for="t in report.tasks" :key="t.phase">阶段 {{ t.phase }} · 子任务 {{ t.complete }}/{{ t.total }} · 失败 {{ t.failed }}</span></div>
      <template v-if="report.phase===3">
        <h3>人工审核</h3>
        <div class="actions">
          <el-button v-for="(label,key) in reviewLabels" :key="key" :type="verdict===key?'primary':'default'" @click="verdict=key;load()">{{ label }} {{ report.review_counts[key]||0 }}</el-button>
          <el-button @click="verdict='';load()">全部候选</el-button>
          <el-button :disabled="report.simulation||!report.finished||exporting" @click="download('confirmed')">导出人工确认漏洞 JSON</el-button>
        </div>
        <p class="subtitle">模型分类和置信度仅供参考。只有人工确认的记录进入漏洞导出。无候选也可能存在检查缺口。</p>
        <div class="controls">
          <el-input v-model="query" clearable maxlength="120" placeholder="搜索标题、摘要、类型或路径" @keyup.enter="load()"/>
          <el-select v-model="severity" clearable placeholder="全部风险" @change="load()">
            <el-option v-for="(label,key) in severityLabels" :key="key" :value="key" :label="label"/>
          </el-select>
          <el-button @click="load()">搜索</el-button>
        </div>
        <article v-for="item in report.items" :key="item.id">
          <div class="actions"><el-tag>{{ severityLabels[item.severity]||item.severity }}</el-tag>
            <b>{{ reviewLabels[item.review] }}</b>
            <span class="subtitle">{{ classes[item.classification]||item.classification }} · 置信度 {{ Math.round(item.confidence*100) }}%</span>
          </div>
          <h3>{{ item.title }}</h3>
          <p>{{ item.summary }}</p>
          <p class="location">{{ item.location.path }} · L{{ item.location.start_line }}–{{ item.location.end_line }}</p>
          <div class="actions">
            <el-button @click="emit('select',item.id)">查看证据与修复建议</el-button>
            <el-button v-if="report.can_review" @click="edit(item)">人工审核</el-button>
          </div>
          <details v-if="item.history.length"><summary>审核历史 · {{ item.history.length }}</summary>
            <p v-for="rev in item.history" :key="rev.revision">{{ new Date(rev.created_at).toLocaleString() }} · {{ rev.operator }} · {{ reviewLabels[rev.verdict] }} · {{ rev.note }}</p>
          </details>
          <form v-if="report.can_review && selected?.id===item.id" @submit.prevent="save">
            <el-select v-model="nextVerdict" placeholder="选择人工结论"><el-option v-for="(label,key) in reviewLabels" :key="key" :value="key" :label="label"/></el-select>
            <el-input v-model="note" maxlength="1500" type="textarea" placeholder="填写审核依据，不要写入凭证"/>
            <el-button native-type="submit" type="primary" :disabled="!note.trim()||!nextVerdict" :loading="saving">保存审核</el-button>
            <el-button @click="selected=undefined">收起</el-button>
          </form>
        </article>
        <div class="actions pager"><span>共 {{ report.total }} 项</span><el-button :disabled="!cursor" @click="load(cursor-20)">上一页</el-button><el-button :disabled="report.next_cursor===null" @click="load(cursor+20)">下一页</el-button></div>
        <details><summary>基础检查记录 · 按类别查看</summary>
          <p class="subtitle">按已完成片段计数。已检查不等于符合安全规范。</p>
          <p v-for="(record,key) in report.checks" :key="key">{{ categories[key]||key }} · 已检查 {{ record.checked||0 }} · 不适用 {{ record.not_applicable||0 }} · 未知 {{ record.unknown||0 }}</p>
          <el-button :disabled="exporting" @click="download('checks')">导出检查记录 JSON</el-button>
        </details>
      </template>
    </template>
  </section>
</template>
<style scoped>
article{border-top:1px solid var(--border);padding:18px 0;overflow-wrap:anywhere}
article h3{margin:12px 0 6px;font-size:18px}article p{line-height:1.65}
summary{cursor:pointer;padding:10px 0}form{margin-top:12px}form>*{margin-top:10px}
</style>
