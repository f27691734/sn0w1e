<script setup lang="ts">
import { useRoute } from 'vue-router'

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
  <div class="layout">
    <aside class="sidebar">
      <RouterLink class="brand" to="/">
        <span class="brand-mark" aria-hidden="true">A</span>
        <span>AI Security <small>Audit Platform</small></span>
      </RouterLink>
      <nav aria-label="主导航">
        <RouterLink v-for="link in links" :key="link.path" :to="link.path" :class="{ selected: selected(link.path) }">
          <span class="nav-icon" aria-hidden="true">{{ link.icon }}</span>{{ link.label }}
        </RouterLink>
      </nav>
      <div class="environment"><span></span> 代码安全审计</div>
    </aside>
    <main class="workspace">
      <RouterView :key="route.fullPath" />
    </main>
  </div>
</template>
