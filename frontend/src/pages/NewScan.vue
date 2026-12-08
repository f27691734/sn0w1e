<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { errorMessage, post, scannerLabels, type Job } from '../api'

const router = useRouter()
const projectName = ref('')
const archive = ref<File>()
const standards = ref(true)
const discovery = ref(true)
const scanner = ref<'static' | 'mock'>('static')
const busy = ref(false)
const error = ref('')

function chooseFile(event: Event) {
  archive.value = (event.target as HTMLInputElement).files?.[0]
}

async function submit() {
  error.value = ''
  const file = archive.value
  if (!file || !file.name.toLowerCase().endsWith('.zip') || file.size === 0 || file.size > 32 * 1024 * 1024) {
    error.value = '请选择非空 ZIP 文件，最大 32 MiB。'
    return
  }
  const body = new FormData()
  body.set('archive', file)
  body.set('project_name', projectName.value.trim())
  body.set('standards', String(standards.value))
  body.set('discovery', String(discovery.value))
  body.set('scanner', scanner.value)
  busy.value = true
  try {
    const scan = await post<Job>('/scans', body)
    await router.push('/scans/' + scan.id)
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <header class="page-header">
    <div><h1>新建扫描</h1><p class="subtitle">上传项目 ZIP，后台将自动识别支持的语言。</p></div>
  </header>
  <section class="panel narrow">
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
    <el-form label-position="top" @submit.prevent="submit">
      <el-form-item label="项目名称">
        <el-input v-model="projectName" maxlength="120" required placeholder="输入项目名称" />
      </el-form-item>
      <el-form-item label="代码 ZIP（最大 32 MiB）">
        <input class="upload" type="file" accept=".zip,application/zip" required aria-label="代码 ZIP" @change="chooseFile">
      </el-form-item>
      <el-form-item label="扫描引擎">
        <el-select v-model="scanner" aria-label="扫描引擎">
          <el-option v-for="(label, key) in scannerLabels" :key="key" :value="key" :label="label" />
        </el-select>
      </el-form-item>
      <el-form-item label="扫描选项">
        <div class="actions">
          <el-checkbox v-model="standards">安全规范检查</el-checkbox>
          <el-checkbox v-model="discovery">漏洞挖掘</el-checkbox>
        </div>
      </el-form-item>
      <el-button native-type="submit" type="primary" :loading="busy" :disabled="busy || !projectName.trim()">
        启动扫描
      </el-button>
    </el-form>
  </section>
</template>
