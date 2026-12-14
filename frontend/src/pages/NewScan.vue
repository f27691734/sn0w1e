<script setup lang="ts">
import { computed, ref } from 'vue'
import { CloudUpload, FileArchive, X, Sparkles, FlaskConical, ArrowRight, ScanSearch, Network, CodeXml, ShieldCheck } from '@lucide/vue'
import { useRouter } from 'vue-router'
import { access, errorMessage, post } from '../api'

const router = useRouter()
const projectName = ref('')
const archive = ref<File>()
const mode = ref<'model'|'simulation'>('model')
const recordTrace = ref(false)
const auxiliaryStatic = ref(true)
const scope = ref('full_audit')
const busy = ref(false)
const error = ref('')

const dragging=ref(false)
const input=ref<HTMLInputElement>()
const stages=[
  { title:'信息收集', desc:'整理语言、框架与接口，建立项目画像', icon:ScanSearch },
  { title:'威胁面分析', desc:'梳理外部入口与信任边界', icon:Network },
  { title:'代码调查', desc:'记录风险候选与证据，交由人工复核', icon:CodeXml }
]
const enabled=computed(()=>scope.value==='full_audit'?3:scope.value==='threat_surface'?2:1)
const modes=[{id:'model',name:'AI 分析',icon:Sparkles},{id:'simulation',name:'模拟运行',icon:FlaskConical}] as const
function choose(files:FileList|null){
  dragging.value=false
  if(!files?.length)return
  const count=files.length
  const file=files[0]
  if(input.value)input.value.value=''
  if(count!==1 || !file.name.toLowerCase().endsWith('.zip') || !file.size || file.size>32*1024*1024){
    error.value='请选择一个非空 ZIP 文件，最大 32 MiB。'
    archive.value=undefined
    return
  }
  if(!projectName.value.trim() || projectName.value===archive.value?.name.slice(0,-4).slice(0,120)){
    projectName.value=file.name.slice(0,-4).slice(0,120)
  }
  archive.value=file
  error.value=''
}

async function submit() {
  if(busy.value || !projectName.value.trim())return
  error.value = ''
  const file = archive.value
  if (!file || !file.name.toLowerCase().endsWith('.zip') || file.size === 0 || file.size > 32 * 1024 * 1024) {
    error.value = '请选择非空 ZIP 文件，最大 32 MiB。'
    return
  }
  const body = new FormData()
  body.set('archive', file)
  body.set('project_name', projectName.value.trim())
  body.set('execution_scope',scope.value)
  body.set('execution_mode',mode.value)
  body.set('trace_enabled',String(recordTrace.value))
  body.set('auxiliary_static',String(auxiliaryStatic.value))
  busy.value = true
  try {
    const scan = await post<{id:string}>('/security-agent/uploads', body)
    await router.push('/operations/' + scan.id)
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <header class="page-header"><h1>新建扫描</h1></header>
  <form class="create" @submit.prevent="submit">
    <section class="panel">
      <h2>项目与代码</h2>
      <label for="name">项目名称</label>
      <el-input id="name" v-model="projectName" maxlength="120" show-word-limit placeholder="上传后自动使用文件名，也可以手动填写" required/>
      <label for="zip">代码仓库</label>
      <input id="zip" ref="input" hidden type="file" accept=".zip,application/zip" aria-label="代码 ZIP" @change="choose(input?.files || null)">
      <div class="drop" :class="{dragging,chosen:archive}" @drop.prevent="choose($event.dataTransfer?.files || null)" @dragover.prevent="dragging=true" @dragleave.prevent="dragging=false">
        <button type="button" class="upload" @click="input?.click()">
          <template v-if="archive">
            <FileArchive :size="32"/><strong>{{archive.name}}</strong>
            <span>{{(archive.size/1024/1024).toFixed(2)}} MiB · 点击更换</span>
          </template>
          <template v-else>
            <CloudUpload :size="35"/><strong>将代码包拖到此处，或 <em>点击上传</em></strong>
            <span>支持 ZIP 格式，最大 32 MiB</span>
          </template>
        </button>
        <button v-if="archive" type="button" class="icon-btn remove" aria-label="移除文件" @click="archive=undefined"><X/></button>
      </div>
      <el-alert v-if="error" :title="error" type="error" :closable="false"/>
      <h2 class="divided">扫描设置</h2>
      <div class="settings">
        <div><label>执行模式</label><div class="segment"><button type="button" v-for="m in modes" :key="m.id" :class="{on:mode===m.id}" :aria-pressed="mode===m.id" @click="mode=m.id"><component :is="m.icon" :size="16"/> {{m.name}}</button></div></div>
        <div><label for="scope">执行范围</label><el-select v-model="scope" id="scope" aria-label="执行范围">
          <el-option value="full_audit" label="完整流程"/>
          <el-option value="information_collection" label="仅信息收集"/>
          <el-option value="threat_surface" label="执行至威胁面分析"/>
        </el-select></div>
      </div>
      <div v-if="scope==='full_audit'" class="switch-row">
        <div>辅助静态规则<p>与 AI 扫描配合使用，无需提前运行。</p></div>
        <el-switch v-model="auxiliaryStatic" aria-label="启用辅助静态规则"/>
      </div>
      <div v-if="access.trace" class="switch-row">
        <div>记录模型对话<p>保留请求、响应与工具结果，可能包含项目源码。</p></div>
        <el-switch v-model="recordTrace" aria-label="记录模型对话"/>
      </div>
    </section>
    <aside class="panel preview">
      <div class="section-head"><h2>执行流程</h2><span class="badge" :class="{paused:mode==='simulation'}">{{mode==='model'?'真实模型':'模拟模式'}}</span></div>
      <div v-for="(step,i) in stages" :key="step.title" class="stage" :class="{omit:i>=enabled}">
        <i><component :is="step.icon" :size="19"/></i>
        <div><strong>{{step.title}}</strong><p>{{i>=enabled?'本次跳过':step.desc}}</p></div>
      </div>
      <div class="safety"><ShieldCheck :size="17"/>{{ mode==='model'?'使用已配置的模型服务。扫描不会执行动态验证或自动利用。':'仅演示流程，模拟结果不代表真实审计结论。' }}</div>
      <el-button native-type="submit" type="primary" :loading="busy" :disabled="busy||!projectName.trim()||!archive">
        {{busy?'正在提交…':mode==='model'?'启动 AI 分析':'启动模拟运行'}} <ArrowRight v-if="!busy"/>
      </el-button>
    </aside>
  </form>
</template>
<style scoped>
.create{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(295px,1fr);gap:20px;align-items:start;max-width:1260px}
.panel{padding:26px}.preview{margin:0}
label{display:block;margin:16px 0 8px;font-weight:500;font-size:13px}
.drop{position:relative;background:var(--tint);border:1px dashed color-mix(in srgb,var(--primary) 44%,var(--border));border-radius:10px}
.drop:hover,.drop.dragging,.chosen{background:var(--active);border-color:var(--primary)}
.upload{display:flex;align-items:center;flex-direction:column;gap:7px;padding:26px 32px;width:100%;color:var(--primary);overflow-wrap:anywhere}
.upload>*{pointer-events:none;max-width:100%}
.upload em{color:var(--primary);font-style:normal}
.upload span,p,.safety{font-size:12px;color:var(--muted)}
.remove{position:absolute;right:6px;top:6px}
.divided{border-top:1px solid var(--border);padding-top:21px;margin:24px 0 0}
.settings{display:grid;grid-template-columns:1.1fr 1fr;gap:16px;margin-bottom:22px}
.segment{width:100%}.segment button{flex:1;padding:4px}
.switch-row{border-top:1px solid var(--border);padding:15px 0;display:flex;align-items:center;justify-content:space-between;gap:12px}
.switch-row:last-child{padding-bottom:0}
p{margin:3px 0 0}
.stage{display:flex;gap:13px;position:relative;padding:12px 0 21px}
.stage i{color:var(--primary);border-radius:11px;background:var(--active);width:38px;height:38px;display:grid;place-items:center;flex:none}
.stage:not(:nth-child(4)):before{content:'';position:absolute;top:53px;bottom:-9px;left:19px;border-left:1px dashed var(--border)}
.omit{opacity:.55}.omit i{background:var(--tint);color:var(--muted)}
.safety{display:flex;align-items:flex-start;gap:7px;padding:14px 0;border-top:1px solid var(--border)}
.preview .el-button{width:100%;min-height:42px}
@media(max-width:1080px){.create{grid-template-columns:1fr}.panel{padding:19px}}
@media(max-width:600px){.settings{grid-template-columns:1fr;gap:0}}
</style>
