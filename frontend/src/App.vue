<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { LayoutDashboard, Plus, ListChecks, ClipboardCheck, Bug, Files, PanelLeft, Search, Moon, Sun, CircleHelp, LogOut, ChevronRight, X, Menu, ArrowRight } from '@lucide/vue'
import { isAxiosError } from 'axios'
import { identify, access, errorMessage } from './api'
import { dark, preference } from './theme'

const ready = ref(false)
const token = ref('')
const error = ref('')
const busy = ref(true)
const requiresToken = ref(false)
const automatic = ref(false)
async function login(){
  busy.value = true
  try {
    const supplied = token.value.trim()
    await identify(supplied)
    automatic.value = !supplied && access.enabled
    ready.value = true
  } catch (e) {
    requiresToken.value = isAxiosError(e) && e.response?.status === 401
    error.value = errorMessage(e)
  }
  finally { token.value=''; busy.value=false }
}
const route = useRoute()
const router = useRouter()
const links = [
  { path:'/', label:'概览', icon:LayoutDashboard },
  { path:'/scans/new', label:'新建扫描', icon:Plus },
  { path:'/scans', label:'扫描任务', icon:ListChecks },
  { path:'/reviews', label:'审核与报告', icon:ClipboardCheck },
  { path:'/findings', label:'漏洞列表', icon:Bug },
  { path:'/reports', label:'报告管理', icon:Files },
]
const current = computed(()=> route.path.startsWith('/operations/') && route.hash==='#report' ? links[3] : links.find(i=>i.path===route.path) ||
  links.find(i=>i.path!=='/' && route.path.startsWith(i.path+'/')) || links[2])
const compact=preference('audit.nav','compact','wide')
const mobile=ref(false)
const guide=ref<HTMLDialogElement>()
const search=ref<HTMLInputElement>()
const query=ref('')
function toggle(){
  if(window.matchMedia('(max-width: 800px)').matches){mobile.value=!mobile.value;return}
  compact.value=!compact.value
}
function keys(e:KeyboardEvent){
  if(e.key==='Escape')mobile.value=false
  if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k' && search.value && !guide.value?.open){
    e.preventDefault();search.value.focus();search.value.select()
  }
}
function find(){
  router.push({path:'/scans',query:query.value.trim()?{q:query.value.trim()}:{} })
  query.value=''
}
function logout(){window.location.reload()}
onMounted(()=>{login();window.addEventListener('keydown',keys)})
onBeforeUnmount(()=>window.removeEventListener('keydown',keys))
watch(() => route.fullPath, (to, from) => {
  mobile.value = false
  if (to.split('#')[0] !== from.split('#')[0]) window.scrollTo(0, 0)
})
</script>

<template>
  <main v-if="!ready" class="login">
    <form class="panel" @submit.prevent="login">
      <img src="/mark.svg" width="42" alt="">
      <h1>AI Security Audit</h1>
      <p v-if="busy">正在连接工作台…</p>
      <template v-else-if="requiresToken">
        <p v-if="error" role="alert">{{ error }}</p>
        <el-input v-model="token" type="password" autocomplete="off" aria-label="操作员令牌" placeholder="操作员令牌"/>
        <p class="subtitle">仅保存在当前页面内存，刷新后需重新输入。</p>
        <el-button type="primary" native-type="submit">进入工作台 <ArrowRight/></el-button>
      </template>
      <template v-else>
        <p role="alert">{{ error }}</p>
        <el-button native-type="submit">重新连接</el-button>
      </template>
    </form>
  </main>
  <div v-else class="layout" :class="{compact,mobile}">
    <button v-if="mobile" class="scrim" aria-label="关闭导航" @click="mobile=false"></button>
    <aside class="sidebar">
      <RouterLink class="brand" to="/" aria-label="AI Security Audit Platform" @click="mobile=false">
        <img src="/mark.svg" width="34" alt=""><span>AI Security<small>AUDIT PLATFORM</small></span>
      </RouterLink>
      <nav aria-label="主导航">
        <template v-for="(link,i) in links" :key="link.path">
          <template v-if="i<4 ? !(access.role==='reader' && i===1) : ['admin','local'].includes(access.role)">
            <small v-if="i===0 || i===4">{{ i===0?'工作空间':'历史规则扫描' }}</small>
            <RouterLink :to="link.path" :title="link.label" :aria-label="link.label" :class="{selected:current.path===link.path}" @click="mobile=false">
              <component :is="link.icon"/><span>{{link.label}}</span>
            </RouterLink>
          </template>
        </template>
      </nav>
      <svg class="terrain" viewBox="0 0 220 154" fill="none" aria-hidden="true">
        <path v-for="i in 23" :key="i" :d="'M-10 '+(50+i*3)+' Q42 '+(102+i*3)+' 101 '+(62+i*3)+' T240 '+(43+i*4)" stroke="currentColor" stroke-width=".7"/>
        <path v-for="i in 18" :key="'a'+i" :d="'M-10 '+(65+i*4)+' Q59 '+(5+i*4)+' 134 '+(69+i*3)+' T240 '+(65+i*2)" stroke="currentColor" stroke-width=".7"/>
      </svg>
      <div class="account">
        <b>{{ access.name?.slice(0,1).toUpperCase() || '本' }}</b>
        <span v-if="automatic">单人测试<small>免登录 · 可审核</small></span>
        <span v-else>{{ access.name || '本地工作区' }}<small>{{ access.enabled ? ({admin:'管理员',reader:'只读用户',operator:'操作员',local:'本地模式'})[access.role] : '未启用鉴权' }}</small></span>
        <button v-if="access.enabled && !automatic" class="icon-btn" aria-label="退出" title="退出" @click="logout"><LogOut/></button>
      </div>
    </aside>
    <div class="body-col">
      <header class="topbar">
        <button class="icon-btn" title="切换导航" aria-label="切换导航" @click="toggle"><PanelLeft class="desk"/><Menu class="mob"/></button>
        <div class="crumb"><span>工作空间</span><ChevronRight :size="14"/><strong>{{ current.label }}</strong></div>
        <form class="quick" role="search" @submit.prevent="find"><Search :size="16"/><input ref="search" v-model="query" placeholder="搜索项目或任务 ID" maxlength="120" aria-label="搜索项目或任务 ID"/><kbd>⌘ / Ctrl K</kbd></form>
        <button class="icon-btn" :title="dark?'浅色模式':'深色模式'" :aria-label="dark?'浅色模式':'深色模式'" @click="dark=!dark"><Sun v-if="dark"/><Moon v-else/></button>
        <button class="icon-btn" title="使用帮助" aria-label="使用帮助" @click="guide?.showModal()"><CircleHelp/></button>
      </header>
      <main class="workspace">
        <section v-if="access.role==='reader' && route.path==='/scans/new'" class="panel">
          <h2>当前账号仅可查看任务</h2><RouterLink to="/scans">返回扫描任务</RouterLink>
        </section>
        <RouterView v-else :key="route.path + JSON.stringify(route.query)" />
      </main>
    </div>
    <dialog ref="guide" aria-label="使用帮助" class="panel guide">
      <div class="section-head"><h2>使用帮助</h2><button class="icon-btn" aria-label="关闭帮助" @click="guide?.close()"><X/></button></div>
      <h3>创建扫描</h3><p>上传不超过 32 MiB 的 ZIP 文件。真实模式会将审计上下文发送至已配置的模型服务，模拟模式适合测试流程。</p>
      <h3>跟踪进度</h3><p>在扫描任务中查看当前阶段、文档校验与事件。按 Ctrl / ⌘ + K 搜索项目名或任务 ID。</p>
      <h3>查看结果</h3><p>打开 AI 任务的「审核与报告」查看风险候选。人工确认后才能进入漏洞导出。历史规则扫描的结果单独管理。</p>
    </dialog>
  </div>
</template>
