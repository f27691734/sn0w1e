<script setup lang="ts">
import { ref, watch } from 'vue'
import { errorMessage, get, parseLabels, type CodeFile, type JobStatus } from '../api'

const props = defineProps<{ jobId: string; status: JobStatus }>()
const files = ref<CodeFile[]>([])
const offset = ref(0)
const language = ref<string>()
const parseStatus = ref<string>()
const error = ref('')
const loading = ref(false)
const pageSize = 20

async function load(nextOffset = 0) {
  loading.value = true
  error.value = ''
  try {
    files.value = await get<CodeFile[]>('/scans/' + props.jobId + '/files', {
      limit: pageSize, offset: nextOffset, language: language.value || undefined,
      parse_status: parseStatus.value || undefined,
    })
    offset.value = nextOffset
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    loading.value = false
  }
}

watch(() => [props.jobId, props.status], () => { void load() }, { immediate: true })
</script>

<template>
  <section class="panel">
    <h2>代码文件索引</h2>
    <div class="controls">
      <el-select v-model="language" clearable placeholder="全部语言" aria-label="文件语言" @change="load()">
        <el-option v-for="item in ['Python', 'Java', 'C', 'C++', 'Go']" :key="item" :value="item" :label="item" />
      </el-select>
      <el-select v-model="parseStatus" clearable placeholder="解析状态" aria-label="解析状态" @change="load()">
        <el-option v-for="(label, key) in parseLabels" :key="key" :value="key" :label="label" />
      </el-select>
      <el-button :loading="loading" @click="load(offset)">刷新文件</el-button>
    </div>
    <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
    <el-table v-loading="loading" :data="files" empty-text="暂无文件索引">
      <el-table-column prop="file_path" label="文件路径" min-width="200" />
      <el-table-column label="语言" width="90">
        <template #default="{ row }">{{ row.language ?? '—' }}</template>
      </el-table-column>
      <el-table-column prop="line_count" label="行数" width="75" />
      <el-table-column label="解析状态" min-width="130">
        <template #default="{ row }"><span :title="row.reason ?? ''">{{ parseLabels[row.parse_status] ?? row.parse_status }}</span></template>
      </el-table-column>
      <el-table-column label="AST" min-width="150">
        <template #default="{ row }">
          <span v-if="row.root_type" :title="'命名节点 ' + row.named_node_count + ' · 语法错误 ' + row.parse_error_count">{{ row.root_type }}</span>
          <span v-else>—</span>
        </template>
      </el-table-column>
      <el-table-column label="SHA256" min-width="130">
        <template #default="{ row }"><span class="location" :title="row.sha256">{{ row.sha256.slice(0, 12) }}</span></template>
      </el-table-column>
    </el-table>
    <div class="actions pager">
      <el-button :disabled="!offset || loading" @click="load(offset - pageSize)">上一页</el-button>
      <el-button :disabled="files.length < pageSize || loading" @click="load(offset + pageSize)">下一页</el-button>
    </div>
  </section>
</template>
