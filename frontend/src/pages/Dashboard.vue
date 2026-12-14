<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { ArrowRight, Plus, ScanLine, Activity, CircleCheck, CircleX, RefreshCw } from '@lucide/vue'
import { LineChart } from 'echarts/charts'
import { GridComponent, TooltipComponent } from 'echarts/components'
import { init, use, type EChartsType } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { operationLabels } from '../security-agent-api'
import { access, get, errorMessage } from '../api'
import { dark } from '../theme'
import type { OperationRow } from '../security-agent-api'
import TaskRows from '../components/TaskRows.vue'
use([LineChart,GridComponent,TooltipComponent,CanvasRenderer])
const LegacyOverview=defineAsyncComponent(()=>import('../components/LegacyOverview.vue'))
const legacy=ref(false)
const rows=ref<OperationRow[]>([])
const groups=ref<Record<string,Record<string,number>>>({})
const days=ref(14)
const loading=ref(false)
const error=ref('')
const chartEl=ref<HTMLElement>()
let chart:EChartsType|undefined
let observer:ResizeObserver|undefined
const colors=['#585ee9','#26b597','#f2ad51','#f36c78','#aab3c6']
const counts=computed(()=>{
  const all:Record<string,number>={}
  for(const group of Object.values(groups.value)){
    for(const [k,v] of Object.entries(group))all[k]=(all[k]||0)+v
  }
  return all
})
const total=computed(()=>Object.values(counts.value).reduce((a,b)=>a+b,0))
const cards=computed(()=>[
  {title:'扫描任务总数',icon:ScanLine,value:total.value,key:'',color:'var(--primary)'},
  {title:'执行中',icon:Activity,value:counts.value.running||0,key:'running',color:'var(--info)'},
  {title:'全流程完成',icon:CircleCheck,value:counts.value.phase_3_completed||0,key:'phase_3_completed',color:'var(--good)'},
  {title:'执行失败',icon:CircleX,value:counts.value.failed||0,key:'failed',color:'var(--bad)'}
])
const mode=ref('')
const selection=computed(()=> mode.value ? groups.value[mode.value]||{} : counts.value)
const subtotal=computed(()=>Object.values(selection.value).reduce((a,b)=>a+b,0))
const slices=computed(()=>{
  const c=selection.value
  const nums=[(c.queued||0)+(c.running||0), (c.phase_1_completed||0)+(c.phase_2_completed||0)+(c.phase_3_completed||0), (c.paused||0)+(c.phase_3_completed_with_gaps||0),c.failed||0]
  nums.push(subtotal.value-nums.reduce((a,b)=>a+b,0))
  let cursor=0
  return nums.map((value,i)=>{
    const start=cursor,ratio=value/(subtotal.value||1)
    cursor+=ratio
    return {name:['等待与执行','阶段完成','暂停或有缺口','执行失败','取消及其他'][i],value,ratio,start,color:colors[i]}
  })
})
const hover=ref<number>()
const focus=computed(()=>hover.value==null ? null : slices.value[hover.value])
const truncated=computed(()=>rows.value.length===100 && total.value>100)
function render(){
  if(!chart || !chartEl.value)return
  const style=getComputedStyle(chartEl.value)
  const text=style.getPropertyValue('--muted')
  const grid=style.getPropertyValue('--border')
  const today=new Date()
  const buckets=Array.from({length:days.value},(_,i)=>new Date(today.getFullYear(),today.getMonth(),today.getDate()+i-days.value+1))
  // The first sampled day may be partial. Do not chart earlier dates as zero.
  const first=truncated.value ? new Date(rows.value[rows.value.length-1].created_at) : undefined
  first?.setHours(0,0,0,0)
  const values=buckets.map(date=>first && date<first ? null :
    rows.value.filter(r=>new Date(r.created_at).toDateString()===date.toDateString()).length)
  chart.setOption({
    animation:!window.matchMedia('(prefers-reduced-motion: reduce)').matches,animationDuration:370,grid:{top:14,right:16,left:30,bottom:25},
    tooltip:{trigger:'axis',renderMode:'richText',backgroundColor:style.getPropertyValue('--surface'),textStyle:{color:text}},
    xAxis:{type:'category',boundaryGap:false,axisLine:{show:false},axisTick:{show:false},axisLabel:{color:text,fontSize:11,hideOverlap:true},
      data:buckets.map(d=>(d.getMonth()+1)+'/'+d.getDate())},
    yAxis:{type:'value',minInterval:1,min:0,max:Math.max(4,...values.map(n=>n??0)),splitNumber:4,axisLabel:{color:text,fontSize:11},
      splitLine:{lineStyle:{type:'dashed',color:grid}}},
    series:[{name:'新建扫描',type:'line',smooth:0.28,smoothMonotone:'x',data:values,showSymbol:values.filter(v=>v!=null).length===1,symbol:'circle',symbolSize:8,
      lineStyle:{width:2.6},color:dark.value?'#9298ff':colors[0],areaStyle:{color:{type:'linear',x:0,y:0,x2:0,y2:1,colorStops:[{offset:0,color:'rgba(93,94,248,.38)'},{offset:1,color:'rgba(93,94,248,.015)'}]}}}]
  })
}
async function load(){
  loading.value=true;error.value=''
  try{
    const [stats,list]=await Promise.all([get<typeof groups.value>('/security-agent/statistics'),get<OperationRow[]>('/security-agent/operations',{limit:100})])
    groups.value=stats;rows.value=list;render()
  }catch(e){error.value=errorMessage(e)}
  finally{loading.value=false}
}
onMounted(()=>{
  if(chartEl.value){
    chart=init(chartEl.value)
    observer=new ResizeObserver(()=>chart?.resize())
    observer.observe(chartEl.value)
  }
  load()
})
watch([days,dark],render,{flush:'post'})
onBeforeUnmount(()=>{chart?.dispose();observer?.disconnect()})
</script>
<template>
  <header class="page-header">
    <h1>安全审计概览</h1>
    <div class="actions"><el-button :loading="loading" aria-label="刷新概览" title="刷新概览" @click="load"><RefreshCw/></el-button>
      <RouterLink v-if="access.role!=='reader'" class="primary" to="/scans/new"><Plus/>新建扫描</RouterLink>
    </div>
  </header>
  <el-alert v-if="error" :title="error" type="error" :closable="false"/>
  <div class="metrics overview">
    <RouterLink v-for="item in cards" :key="item.title" class="metric" :to="{path:'/scans',query:item.key?{status:item.key}:{}}" :style="{'--accent':item.color}">
      <span>{{item.title}}<strong>{{ loading || error ? '—' : item.value.toLocaleString() }}</strong></span>
      <i><component :is="item.icon" :size="22"/></i>
    </RouterLink>
  </div>
  <div class="graphs">
    <section class="panel">
      <div class="section-head">
        <h2>扫描趋势</h2>
        <div class="segment"><button v-for="d in [7,14,30]" :key="d" :class="{on:days===d}" :aria-pressed="days===d" @click="days=d">{{d}} 天</button></div>
      </div>
      <div class="chart-caption"><i class="dot"></i>每日新建任务 {{truncated?'· 仅统计最近 100 个任务':''}}</div>
      <div ref="chartEl" class="trend" role="img" :aria-label="'最近 '+days+' 天任务趋势'"></div>
    </section>
    <section class="panel">
      <div class="section-head"><h2>任务状态分布</h2><select v-model="mode" aria-label="统计模式" class="mode">
        <option value="">全部模式</option><option value="model">真实模型</option><option value="simulation">模拟任务</option>
        </select></div>
      <div class="distribution">
        <div class="ring">
          <svg viewBox="0 0 120 120">
            <circle cx="60" cy="60" r="50" fill="none" stroke="var(--border)" stroke-width="12"/>
            <circle v-for="(s,i) in slices" :key="s.name" cx="60" cy="60" r="50" fill="none" :stroke="s.color" :opacity="hover==null||hover===i?1:.3" :stroke-width="hover===i?14:12" pathLength="100"
             :stroke-dasharray="Math.max(0,s.ratio*100-(s.ratio<1?Math.min(s.ratio*20,.58):0))+' 100'" :stroke-dashoffset="-s.start*100" transform="rotate(-90 60 60)" @mouseenter="hover=i" @mouseleave="hover=undefined"/>
          </svg>
          <span><strong>{{loading||error?'—':focus?Math.round(focus.ratio*100)+'%':subtotal}}</strong>{{focus?.name||'全部任务'}}</span>
        </div>
        <div class="legend"><div v-for="(s,i) in slices" :key="s.name" tabindex="0" @focus="hover=i" @blur="hover=undefined" @mouseenter="hover=i" @mouseleave="hover=undefined">
          <i :style="{background:s.color}"></i>{{s.name}}<strong>{{loading||error?'—':s.value}}</strong>
        </div></div>
      </div>
    </section>
  </div>
  <section class="panel">
    <div class="section-head"><h2>最近扫描</h2><RouterLink class="action-link" to="/scans">全部任务<ArrowRight/></RouterLink></div>
    <el-skeleton v-if="loading" :rows="3" animated/>
    <TaskRows v-else-if="!error" :rows="rows.slice(0,5)" brief>还没有扫描记录</TaskRows>
    <p v-else>{{error}}</p>
  </section>
  <details class="archive" v-if="!error && !loading"><summary>真实模型与模拟任务明细</summary>
    <div class="split">
      <div v-for="(group,kind) in groups" :key="kind" class="panel">
        <h2>{{kind==='model'?'真实模型':'模拟任务'}} · {{Object.values(group).reduce((a,b)=>a+b,0)}}</h2>
        <dl class="breakdown"><div v-for="(value,key) in group" :key="key"><dt>{{operationLabels[key]||key}}</dt><dd>{{value}}</dd></div></dl>
      </div>
    </div>
  </details>
  <details v-if="['local','admin'].includes(access.role)" class="archive" @toggle="legacy=($event.target as HTMLDetailsElement).open">
    <summary>独立规则扫描与历史数据</summary><LegacyOverview v-if="legacy"/>
  </details>
</template>
<style scoped>
.mode{cursor:pointer;color:var(--muted);font-size:13px;background:var(--surface);border:1px solid var(--border);padding:5px;border-radius:6px}
.overview a{display:flex;justify-content:space-between;align-items:center;font-weight:500}
.overview a:hover{text-decoration:none;border-color:var(--accent);color:var(--accent)}
.overview i{background:color-mix(in srgb,var(--accent) 10%,var(--surface));color:var(--accent);border-radius:12px;display:grid;place-items:center;width:44px;height:44px}
.graphs{margin:18px 0;display:grid;grid-template-columns:1.55fr 1fr;gap:18px}
.graphs .panel{margin:0}
.trend{height:190px}
.chart-caption{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);margin-bottom:4px}
.chart-caption i{color:var(--primary);width:8px;height:8px}
.distribution{display:flex;justify-content:space-around;align-items:center;gap:6%;height:230px}
.ring{position:relative;width:49%;max-width:202px}
.ring svg{display:block;width:100%}
.ring span{position:absolute;inset:20%;display:grid;align-content:center;text-align:center;color:var(--muted);font-size:12px;pointer-events:none}
.ring strong{font-size:clamp(22px,2vw,32px);line-height:1.35}
.legend{flex:1;max-width:190px}
.legend div{display:flex;align-items:center;gap:9px;white-space:nowrap;padding:7px 0;font-size:13px}
.legend i{width:9px;height:9px;border-radius:3px}.legend strong{margin-left:auto}
.archive{margin:22px 0;color:var(--muted)}.archive summary{margin-bottom:14px}
@media(max-width:1160px){.graphs{grid-template-columns:1.25fr 1fr}}
@media(max-width:1000px){.graphs{grid-template-columns:1fr}.distribution{height:auto}.ring{max-width:166px}}
@media(max-width:560px){.overview a{padding:13px}.overview i{height:30px;width:30px;border-radius:8px}.overview svg{width:17px}.segment button{padding:4px 8px}.graphs{gap:12px;margin:12px 0}.distribution{gap:4%}.legend div{font-size:12px;gap:5px}.ring span{font-size:11px}}
</style>
