<script setup lang="ts">
import { ref } from 'vue'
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
  <header class="page-header">
    <div><h1>新建扫描</h1><p class="subtitle">上传项目 ZIP，直接启动 AI 信息收集、威胁面分析和代码调查，无需先运行静态扫描。</p></div>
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
      <el-form-item label="执行模式">
        <el-select v-model="mode"><el-option value="model" label="AI 分析"/><el-option value="simulation" label="明确标记的模拟模式"/></el-select>
      </el-form-item>
      <el-form-item label="执行范围">
        <el-select v-model="scope">
          <el-option value="full_audit" label="完整流程"/>
          <el-option value="information_collection" label="仅信息收集"/>
          <el-option value="threat_surface" label="执行至威胁面分析"/>
        </el-select>
      </el-form-item>
      <el-form-item v-if="scope==='full_audit'"><el-checkbox v-model="auxiliaryStatic">启用辅助静态规则（不作为 AI 扫描前置）</el-checkbox></el-form-item>
      <el-form-item v-if="access.trace"><el-checkbox v-model="recordTrace">记录模型对话</el-checkbox></el-form-item>
      <el-alert title="按所选范围依次执行。结果为待人工复核候选，不执行动态验证或自动利用。" type="info" :closable="false"/>
      <el-button native-type="submit" type="primary" :loading="busy" :disabled="busy || !projectName.trim()">
        启动 AI 分析
      </el-button>
    </el-form>
  </section>
</template>
