<script setup lang="ts">
import { useRoute } from 'vue-router'

import { onMounted, ref } from 'vue'
import { identify, access, errorMessage } from './api'

const ready = ref(false)
const token = ref('')
const error = ref('')
const busy = ref(false)
async function login(){
  busy.value = true
  try { await identify(token.value.trim()); ready.value = true }
  catch (e) { error.value = errorMessage(e) }
  finally { token.value = ''; busy.value = false }
}
onMounted(login)
function logout(){ window.location.reload() }
const route = useRoute()
const links = [
  { path: '/', label: '概览', icon: '▦' },
  { path: '/scans/new', label: '新建扫描', icon: '+' },
  { path: '/scans', label: '扫描任务', icon: '≡' },
  { path: '/findings', label: '漏洞列表', icon: '◇' },
  { path: '/reports', label: '报告管理', icon: '▤' },
]

function selected(path: string) {
  if (path === '/scans' && route.path === '/scans/new') return false
  return route.path === path || (path !== '/' && route.path.startsWith(path + '/'))
}
</script>

<template>
  <main v-if="!ready" class="workspace" style="max-width:460px;margin:12vh auto">
    <form class="panel" @submit.prevent="login">
      <h1>AI Security Audit</h1>
      <p v-if="error">{{ error }}</p>
      <el-input v-model="token" type="password" autocomplete="off" aria-label="操作员令牌" placeholder="操作员令牌"/>
      <p class="subtitle">仅保存在当前页面内存，刷新后需重新输入。</p>
      <el-button type="primary" native-type="submit" :loading="busy">进入工作台</el-button>
    </form>
  </main>
  <div v-else class="layout">
    <aside class="sidebar">
      <RouterLink class="brand" to="/">
        <span class="brand-mark" aria-hidden="true">A</span>
        <span>AI Security <small>Audit Platform</small></span>
      </RouterLink>
      <nav aria-label="主导航">
        <RouterLink v-for="link in links.filter((_,i) => ['admin','local'].includes(access.role) || (i<3 && !(access.role==='reader' && i===1)))" :key="link.path" :to="link.path" :class="{ selected: selected(link.path) }">
          <span class="nav-icon" aria-hidden="true">{{ link.icon }}</span>{{ link.label }}
        </RouterLink>
      </nav>
      <div class="environment"><span></span> {{ access.name || '本地模式 · 未鉴权' }}</div>
      <el-button v-if="access.enabled" text style="color:white" @click="logout">退出</el-button>
    </aside>
    <main class="workspace">
      <RouterView :key="route.fullPath" />
    </main>
  </div>
</template>
