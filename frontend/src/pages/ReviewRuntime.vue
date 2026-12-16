<script setup lang="ts">
import {computed,onUnmounted,ref,watch} from 'vue'
import {access,errorMessage,get} from '../api'
import {explain, stages, type Gap,type JobDetail,type ReviewPage,type Runtime} from '../code-review-api'
const props = defineProps<{job:JobDetail;busy:boolean}>()
defineEmits<{recover:[string]}>()
const base = '/code-review/jobs/'+props.job.id
const metrics=ref<Runtime>()
const gaps=ref<ReviewPage<Gap>>()
const stage=ref('')
const errors=ref(false)
const offset=ref(0)
const skip=ref(0)
const warning=ref('')
const now=ref(Date.now()/1000)
const active=computed(()=>['running','queued'].includes(props.job.status))
const allowed=computed(()=>props.job.status==='partial'&&!props.job.simulation&&access.role!=='reader')
const current=computed(()=>metrics.value?.items.find(c=>c.status==='running'))
const totals=computed(()=>metrics.value?.total)
const reviewShare=computed(()=>{
  const elapsed=totals.value?.elapsed_ms
  const review=metrics.value?.stages.project_challenge?.elapsed_ms ?? 0
  return elapsed ? (100*review/elapsed).toFixed(1)+'%' : '—'
})
const label=(s:string)=>stages[s.replace(/^project_/,'')]||s
const seconds=(n?:number)=>n==null||!Number.isFinite(n)?'未知':(n/1000).toFixed(1)+' s'
const length=(n:number)=>Math.floor(Math.max(0,n)/60)+' 分 '+Math.floor(Math.max(0,n)%60)+' 秒'
const progress=computed(()=>props.job.progress)
const running=computed(()=>props.job.stages.indexOf(props.job.stage))
let request=0
let gapRequest=0
async function load(n=0) {
  const seq=++request
  try{
    const result=await get<Runtime>(base+'/runtime',{offset:n,errors:errors.value,stage:stage.value})
    if(seq===request){metrics.value=result;offset.value=n}
  }catch(e){warning.value=errorMessage(e)}
}
async function loadGaps(n=0) {
  const seq=++gapRequest
  if(!props.job.progress || !((progress.value?.states.blocked||0)+(progress.value?.states.needs_info||0))){
    gaps.value=undefined;skip.value=0;return
  }
  try{
    const result=await get<ReviewPage<Gap>>(base+'/gaps',{offset:n})
    if(seq===gapRequest){gaps.value=result;skip.value=n}
  }catch(e){warning.value=errorMessage(e)}
}
watch([()=>props.job.updated,()=>props.job.status],()=>{void load(offset.value);void loadGaps(skip.value)},{immediate:true})
const timer=setInterval(()=>{if(active.value){now.value=Date.now()/1000;void load(offset.value)}},5000)
onUnmounted(()=>clearInterval(timer))
</script>
<template>
<section class="panel review-console">
  <div class="line">
    <h2>{{ active ? '当前进度' : '执行概览' }}</h2>
    <span>第 {{ running+1 }} / {{ job.stages.length }} 阶段 · {{ stages[job.stage] }}</span><span class="spacer"/>
    <span>自上传 {{ length((active?now:job.updated)-job.created) }}</span>
  </div>
  <template v-if="progress">
    <div class="stage-meter" aria-hidden="true"><i v-for="(_,i) of job.stages" :key="i" :class="{done:i<running || (i===running && ['completed','partial'].includes(job.status)),current:active && i===running}"/></div>
    <p>{{ progress.summaries[job.stage] }}</p>
    <div v-if="progress.total" class="line">
      <b>初审 {{ progress.assessed }} / {{ progress.total }} 个工作项</b>
      <span>等待初审 {{ progress.states.queued||0 }}</span>
      <span>材料有缺口 {{ progress.coverage_gaps }}</span>
      <span v-if="progress.review">无需复核 {{ progress.review.not_required_units }} 个工作项</span>
    </div>
    <div v-if="progress.review" class="line">
      <b>问题复核 {{ progress.review.completed }} / {{ progress.review.issues }} 条</b>
      <span>等待复核 {{ progress.review.pending }}</span>
      <span class="warn" v-if="progress.review.blocked">复核受阻 {{ progress.review.blocked }} 条</span>
      <span v-if="progress.states.blocked">技术受阻 {{ progress.states.blocked }} 个工作项</span>
      <span v-if="metrics?.stages.project_challenge">复核请求 {{ metrics.stages.project_challenge.logical_requests }} 批 · 含纠正共 {{ metrics.stages.project_challenge.attempts }} 次调用</span>
    </div>
    <p v-if="totals?.elapsed_ms && job.stage !== 'assess' && (metrics?.stages.project_challenge || !active)">
      问题复核 {{ seconds(metrics?.stages.project_challenge?.elapsed_ms ?? 0) }} · 占已记录调用耗时 {{ reviewShare }}（含重试和纠正）
    </p>
    <details>
      <summary>各阶段摘要 · {{ job.edition }} · 归档编码 {{ job.encoding }}</summary>
      <p v-if="(job.knowledge?.security ?? job.knowledge?.enterprise)">安全规范 {{ job.knowledge?.security ?? job.knowledge?.enterprise }} · 强制纳入 {{ job.knowledge.mandatory?.length }} 项。每次调用的条款和参考资料摘要可在下方记录查看。</p>
      <p v-if="job.knowledge">条款来源 {{ job.knowledge.source }} · {{ job.knowledge.version || '版本未知' }} · 回归集 {{ job.knowledge.sample_suite }}</p>
      <p v-for="(s,i) in job.stages" :key="s"><b>{{ stages[s] }}</b>　{{ i>running?'尚未执行':progress.summaries[s] }}</p>
    </details>
  </template>
  <el-alert v-if="warning" :title="warning" type="warning" @close="warning=''"/>
  <div v-if="current && active" class="soft">
    {{ label(current.stage) }} · 本次已等待 {{ length(now-current.started) }} ·
    {{ !current.metrics.cli_started ? '等待客户端启动回报' : current.metrics.first_text_ms==null ? '等待首段可见文本' : '收到文本，等待完整回执' }}
    <p v-if="current.metrics.last_progress_ms!=null">最近有效事件在启动后 {{ seconds(Number(current.metrics.last_progress_ms)) }}，内部排队时间未知。</p>
  </div>
  <template v-if="metrics && totals">
    <details>
      <summary>调用与预算 · {{ totals.attempts||0 }} 次尝试 · {{ totals.committed||0 }} 份入账 · {{ totals.failed||0 }} 次失败 · CLI 累计 {{ seconds(totals.cli_ms) }}</summary>
      <p>已记录启动 {{ totals.cli_started||0 }} 次，输入 {{ totals.input_tokens??'未知' }}，输出 {{ totals.output_tokens??'未知' }}，缓存读取 {{ totals.cache_read_input_tokens??'未知' }}，写入 {{ totals.cache_creation_input_tokens??'未知' }} Token。缺少完整用量 {{ totals.usage_missing||0 }} 次。仅汇总上报值，推理用量未知。</p>
      <p v-if="totals.logical_requests">首次通过 {{ totals.first_pass||0 }} / {{ totals.logical_requests }} · 可见回复 {{ totals.visible_chars??'未知' }} 字符 · 提示词 {{ totals.prompt_bytes }} B · 进程组峰值 {{ totals.peak_rss?Math.round(totals.peak_rss/1048576)+' MiB':'未知' }}</p>
      <p>调用 {{ totals.attempts||0 }} / {{ metrics.limits.max_calls||'不限' }} · 累计调用时间 {{ seconds(totals.elapsed_ms||0) }} / {{ metrics.limits.max_seconds||'不限' }} 秒 · 磁盘保留 {{ metrics.limits.min_free_mb }} MiB。预算耗尽后需管理员调整限额再恢复。</p>
      <p>每次调用仅汇总最终用量。模型、推理强度和输出上限沿用 CLI 默认，未知值不会估算。</p>
      <p v-if="!totals.attempts">暂时没有明细。升级前的调用不会补录。</p>
      <div v-for="(v,k) of metrics.stages" :key="k" class="list-item">
        <strong>{{ label(k) }}</strong>　{{ v.attempts }} 次 · 纠正 {{ v.correction||0 }} · 重试 {{ v.retry||0 }} · 耗时 {{ seconds(v.elapsed_ms) }} · 输入 / 输出 {{ v.input_tokens??'—' }} / {{ v.output_tokens??'—' }} · 缓存读 / 写 {{ v.cache_read_input_tokens??'—' }} / {{ v.cache_creation_input_tokens??'—' }}
      </div>
      <div class="line">
        <select v-model="stage" @change="load()" aria-label="选择调用阶段"><option value="">全部阶段</option>
          <option v-for="(_,s) of metrics.stages" :key="s" :value="s">{{ label(s) }}</option></select>
        <label><input v-model="errors" type="checkbox" @change="load()"> 仅异常</label>
        <button :disabled="offset===0" @click="load(offset-50)">上一页</button>
        <button :disabled="!metrics.has_more" @click="load(offset+50)">下一页</button>
      </div>
      <details v-for="c of metrics.items" :key="c.id">
        <summary>#{{ c.metrics.sequence }} · {{ label(c.stage) }} · {{ c.kind }} · {{ explain(c.error)||c.status }} · {{ seconds(c.elapsed_ms) }}</summary>
        <p>{{ new Date(c.started*1000).toLocaleString() }} · {{ c.id }} · 工作项 {{ c.unit_id||'阶段调用' }}</p>
        <p v-if="c.metrics.batch_size">本批 {{ c.metrics.batch_size }} 条问题，校验通过 {{ c.metrics.accepted??'尚未返回' }}</p>
        <p>首个事件 {{ seconds(Number(c.metrics.first_event_ms??NaN)) }} · 首段文本 {{ c.metrics.first_text_ms==null?'未知':seconds(Number(c.metrics.first_text_ms)) }} · 可见字符 {{ c.metrics.visible_chars??'未知' }} · 提示词 {{ c.metrics.prompt_bytes }} B</p>
        <p>CLI {{ c.metrics.cli_version||'未知' }} · 模型 {{ c.metrics.model||'未知' }} · 推理强度 {{ c.metrics.effort||'未知' }} · 模型输出上限未知</p>
        <p v-if="c.metrics.free_bytes">登录目录所在盘剩余 {{ Math.round(Number(c.metrics.free_bytes)/1048576) }} MiB · 保留 {{ metrics.limits.min_free_mb }} MiB</p>
        <pre>{{ JSON.stringify(c.metrics,null,2) }}</pre>
      </details>
    </details>
  </template>
  <details v-if="gaps">
    <summary class="warn">逐项查看受阻与补证原因</summary>
    <p>只重试技术受阻步骤，保留已完成的回执和人工记录。材料不足需要人工补证。</p>
    <div class="line">
      <el-button v-if="allowed && progress?.states.blocked" :disabled="busy" @click="$emit('recover','/retry')">重试全部可恢复项</el-button>
      <button :disabled="!skip" @click="loadGaps(skip-50)">上一页</button>
      <button :disabled="!gaps.has_more" @click="loadGaps(skip+50)">下一页</button>
    </div>
    <div v-for="item in gaps.items" :key="item.id" class="list-item">
      {{ item.path }}:{{ item.start }}–{{ item.end }} · {{ stages[item.step] }} · {{ explain(item.reason) }}
      <p v-if="item.limitation||item.note">{{ item.limitation }} {{ item.note }}</p>
      <el-button v-if="allowed && item.retryable" :disabled="busy" @click="$emit('recover','/retry?unit_id='+item.id)">只重试此步骤</el-button>
    </div>
  </details>
</section>
</template>
<style scoped>
.stage-meter{display:flex;gap:4px;margin-top:12px}
.stage-meter i{flex:1;height:4px;background:var(--border);border-radius:3px}
.stage-meter .done{background:var(--primary)}
.stage-meter .current{background:var(--primary);opacity:.5}
details{padding:8px 0}
summary{cursor:pointer}
pre{white-space:pre-wrap;overflow-wrap:anywhere}
</style>
