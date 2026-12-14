<script setup lang="ts">
import { FileText, Files } from '@lucide/vue'
import {computed,ref,nextTick} from 'vue'
import {errorMessage,get} from '../api'
const props=defineProps<{id:string;files:{id:string;path:string;status:string}[]}>()
const doc=ref('')
const headingEl=ref<HTMLElement>()
const name=ref('')
const error=ref('')
const index=ref(0)
const states:Record<string,string>={draft:'草稿',validated:'已校验',invalid:'未通过'}
const titles:Record<string,string>={'project-profile.md':'项目画像','component-map.md':'组件清单','file-inventory.md':'文件资产','interface-inventory.md':'接口清单','git-history-summary.md':'历史变更',
  'attacker-profiles.md':'攻击者画像','trust-boundary-map.md':'信任边界','attack-surface-map.md':'攻击面清单',
  'security-control-map.md':'安全控制','threat-scenarios.md':'威胁场景','coverage-ledger.md':'覆盖记录',
  'audit-plan.md':'审计计划','investigation-index.md':'调查索引','finding-records.md':'发现记录','investigation-summary.md':'调查摘要'}
let request=0
async function open(path:string,title:string){
  const ticket=++request
  try {
    const data=await get<{markdown?:string}>('/security-agent/operations/'+props.id+'/'+path)
    if(ticket!==request)return
    name.value=title
    doc.value=data.markdown??Object.entries(data).map(([key,value])=>'## '+key+'\n'+JSON.stringify(value,null,2)).join('\n')
    index.value=0
    error.value=''
    await nextTick()
    if(ticket===request)headingEl.value?.scrollIntoView({block:'start'})
  } catch(e){if(ticket===request)error.value=errorMessage(e)}
}
const pages=computed(()=>{
  const values:{title:string;lines:string[]}[]=[]
  let fence=false
  for(const line of doc.value.split('\n')){
    if(/^(```|~~~)/.test(line))fence=!fence
    const heading=!fence && line.match(/^#{1,6}\s+(.+)$/)
    if(heading||!values.length||values[values.length-1].lines.length>=150)
      values.push({title:heading?heading[1]:values.length?'续页 '+(values.length+1):'文档开头',lines:[]})
    values[values.length-1].lines.push(line)
  }
  return values
})
</script>
<template>
  <section class="panel" id="artifacts">
    <div class="section-head">
      <h2>阶段产物与项目资料</h2>
      <div class="actions"><el-button @click="open('phase-1','项目画像与历史概况')">项目画像与历史概况</el-button><el-button @click="open('phase-2','威胁模型与版本')">威胁模型与版本</el-button></div>
    </div>
    <el-alert v-if="error" type="warning" :title="error"/>
    <div v-if="!files.length" class="empty"><Files/>等待模型生成产物</div>
    <div v-else class="files">
      <button v-for="file in files" :key="file.id" @click="open('artifacts/'+file.id,file.path)" :class="{on:name===file.path}">
        <FileText :size="18"/><span>{{titles[file.path.split('/').pop()||'']||file.path.split('/').pop()}}<small>{{file.path}}</small></span>
        <span class="badge" :class="file.status">{{states[file.status]||file.status}}</span>
      </button>
    </div>
    <template v-if="name">
      <h3 ref="headingEl" class="location">{{ name }}</h3>
      <div class="actions">
        <el-select v-model="index" filterable style="max-width:420px" aria-label="文档章节">
          <el-option v-for="(part,i) in pages" :key="i" :value="i" :label="(i+1)+' · '+part.title.slice(0,110)"/>
        </el-select>
        <el-button :disabled="index===0" @click="index--">上一节</el-button><el-button :disabled="index+1>=pages.length" @click="index++">下一节</el-button>
        <el-button @click="request++;name='';doc=''">收起</el-button>
      </div>
      <pre :key="name+index" class="source-code">{{ pages[index]?.lines.join('\n') }}</pre>
    </template>
  </section>
</template>
<style scoped>
.files{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,365px),1fr));gap:10px}
.files button{display:flex;align-items:center;gap:12px;padding:13px;text-align:left;border:1px solid var(--border);border-radius:8px;overflow-wrap:anywhere}
.files button:hover,.files button.on{border-color:var(--primary);background:var(--active)}
.files svg{color:var(--primary)}small{display:block;color:var(--muted)}
.badge{margin-left:auto}
</style>
