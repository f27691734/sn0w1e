import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createWebHistory } from 'vue-router'
import {
  ElAlert, ElButton, ElCheckbox, ElForm, ElFormItem, ElInput, ElOption,
  ElProgress, ElSelect, ElSkeleton, ElSwitch, ElTable, ElTableColumn, ElTag, ElLoading,
} from 'element-plus'
import 'element-plus/dist/index.css'
import 'element-plus/theme-chalk/dark/css-vars.css'
import './style.css'
import App from './App.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: () => import('./pages/Dashboard.vue') },
    { path: '/scans/new', component: () => import('./pages/NewScan.vue') },
    { path: '/reviews', component: () => import('./pages/CodeReviewList.vue') },
    { path: '/scans', component: () => import('./pages/CodeReviewList.vue') },
    { path: '/history/scans', component: () => import('./pages/Scans.vue') },
    { path: '/code-reviews/:id', component: () => import('./pages/CodeReviewJob.vue') },
    { path: '/operations/:id', component: () => import('./pages/SecurityOperation.vue') },
    { path: '/scans/:id', component: () => import('./pages/ScanDetail.vue') },
    { path: '/findings', component: () => import('./pages/Findings.vue') },
    { path: '/findings/:id', component: () => import('./pages/FindingDetail.vue') },
    { path: '/reports', component: () => import('./pages/Reports.vue') },
    { path: '/reports/:id', component: () => import('./pages/ReportDetail.vue') },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

const app = createApp(App).use(createPinia()).use(router)
for (const component of [
  ElAlert, ElButton, ElCheckbox, ElForm, ElFormItem, ElInput, ElOption,
  ElProgress, ElSelect, ElSkeleton, ElSwitch, ElTable, ElTableColumn, ElTag,
]) {
  app.use(component)
}
app.use(ElLoading).mount('#app')
