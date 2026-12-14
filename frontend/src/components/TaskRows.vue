<script setup lang="ts">
import { ref } from 'vue'
import { FolderGit2, ChevronRight, Copy, Check, Inbox } from '@lucide/vue'
import { phases, operationLabels, stageCount, type OperationRow } from '../security-agent-api'
defineProps<{rows:OperationRow[]; brief?:boolean; report?:boolean}>()
const copied=ref('')
const manual=ref('')
async function copy(id:string){
  manual.value=''
  try{
    await navigator.clipboard.writeText(id)
    copied.value=id
    setTimeout(()=>{if(copied.value===id)copied.value=''},1500)
  }catch{manual.value=id}
}
function stamp(time:string){
  return new Date(time).toLocaleString('sv-SE',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'})
}
const short:Record<string,string>={phase_3_completed:'已完成',phase_3_completed_with_gaps:'完成 · 有缺口'}
</script>
<template>
  <div class="taskrows">
    <div class="line cap"><span>项目名称</span><span>模型</span><span>当前阶段</span><span>状态</span><span>创建时间</span><span/></div>
    <div v-for="row in rows" :key="row.id" class="line item">
      <div class="project">
        <span class="folder"><FolderGit2 :size="18"/></span>
        <div>
          <RouterLink :to="'/operations/'+row.id+(report?'#report':'')" :title="row.project_name">{{row.project_name || '未命名项目'}}</RouterLink>
          <button v-if="!brief" class="location" :title="'复制任务 ID '+row.id" @click="copy(row.id)">{{row.id.slice(0,8)}} <Check v-if="copied===row.id" :size="12"/><Copy v-else :size="12"/></button>
        </div>
      </div>
      <span class="model" :title="row.state.identity.model">{{ row.state.identity.simulation?'模拟模式':row.state.identity.model }}</span>
      <div class="stepcell">
        <span class="mini" :title="'阶段 '+row.state.phase+' / '+stageCount(row.state)">
          <i v-for="n in stageCount(row.state)" :key="n" :class="{lit:n<=row.state.phase}"></i>
        </span>{{ phases[row.state.phase-1] }}
      </div>
      <span class="badge" :class="row.state.status" :title="operationLabels[row.state.status]">{{ short[row.state.status] || operationLabels[row.state.status] || row.state.status }}</span>
      <time>{{ stamp(row.created_at) }}</time><ChevronRight :size="16" class="arr"/>
    </div>
    <div v-if="!rows.length" class="empty"><Inbox :size="28"/><slot>暂无匹配的任务</slot></div>
    <div v-if="manual" class="actions">请手动复制任务 ID <code>{{manual}}</code><el-button @click="manual=''">关闭</el-button></div>
  </div>
</template>
<style scoped>
.taskrows{container-type:inline-size}
.line{display:grid;grid-template-columns:minmax(150px,1.45fr) minmax(104px,1fr) 1fr minmax(112px,.8fr) 140px 18px;align-items:center;gap:12px;font-size:13px;padding:13px 10px;position:relative;border-bottom:1px solid var(--border)}
.line:last-child{border:0}
.line:hover,.cap{background:var(--tint)}
.cap{color:var(--muted);font-size:12px;padding:9px 10px;border:0;border-radius:6px}
.project,.stepcell,.mini{display:flex;align-items:center;gap:10px;min-width:0}
.folder{background:var(--active);color:var(--primary);display:grid;place-items:center;min-width:32px;height:32px;border-radius:8px}
.item:nth-child(3n) .folder{color:var(--info);background:color-mix(in srgb,var(--info) 10%,var(--surface))}
.item:nth-child(3n + 1) .folder{color:var(--good);background:color-mix(in srgb,var(--good) 10%,var(--surface))}
.project>div,.model,a{min-width:0}
.model,a{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
a{font-size:14px;color:var(--text);font-weight:600}
a:after{content:'';position:absolute;inset:0}
.item:hover a{color:var(--primary);text-decoration:none}
.location{position:relative;display:flex;align-items:center;gap:6px;margin-top:4px}
.location:hover{color:var(--primary)}
.badge{justify-self:start}
.mini{gap:3px}.mini i{height:12px;width:4px;border-radius:2px;background:var(--border)}.mini .lit{background:var(--primary)}
time,.arr{color:var(--muted)}
@container (max-width:810px){
.line{grid-template-columns:1.2fr 1fr 1fr 120px 16px}.line>:nth-child(5){display:none}
}
@container (max-width:610px){
.cap,.item .model,.arr{display:none}
.item{grid-template-columns:minmax(0,1fr) auto;padding:13px 0;gap:10px 6px}
.badge{grid-area:1/2;justify-self:end}
.item time{display:block;font-size:11px;text-align:right}
.stepcell{font-size:12px}
}
</style>
