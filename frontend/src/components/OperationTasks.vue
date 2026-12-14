<script setup lang="ts">
import { ref, watch } from 'vue'
import { get, errorMessage } from '../api'
const props = defineProps<{ operationId: string; phase: number; canRetry: boolean; reload: number }>()
const emit = defineEmits<{ retry: [id:string] }>()
interface Task { id:string; kind?:string; status:string; error_code?:string; validation_errors?:Array<{path:string;type:string}> }
const rows = ref<Task[]>([])
const cursor = ref(0)
const total = ref(0)
const failed = ref(props.canRetry)
const error = ref('')
const limit = 20
let seq = 0
async function load(offset: number) {
  const current = ++seq
  try {
    const page = await get<{items:Task[];total:number}>('/security-agent/operations/'+props.operationId+'/phase-'+props.phase+'/tasks',
      {cursor:offset,limit,failed_only:failed.value})
    if (seq !== current) return
    if (offset > 0 && page.total <= offset) { await load(0); return }
    rows.value=page.items
    cursor.value=offset
    total.value=page.total
    error.value=''
  } catch(e) { if (seq === current) error.value=errorMessage(e) }
}
watch(() => props.reload, () => void load(cursor.value), {immediate:true})
watch(failed, () => void load(0))
</script>
<template>
  <section class="panel">
    <h2>{{ phase === 2 ? '接口任务' : '调查任务' }}</h2>
    <div class="actions">
      <el-checkbox v-model="failed">只看失败</el-checkbox>
      <el-button @click="load(cursor)">刷新</el-button>
      <el-button :disabled="!cursor" @click="load(cursor-limit)">上一页</el-button>
      <el-button :disabled="cursor+limit>=total" @click="load(cursor+limit)">下一页</el-button>
      <span>{{ total ? cursor+1 : 0 }}–{{ cursor+rows.length }} / {{ total }}</span>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <div v-for="task in rows" :key="task.id" class="location">
      {{ task.kind || '' }} {{ task.id }} · {{ task.status }} {{ task.error_code }}
      <el-button v-if="canRetry && task.status==='failed'" @click="emit('retry',task.id)">重试本任务</el-button>
      <details v-if="task.validation_errors?.length">
        <summary>查看校验问题（{{task.validation_errors.length}}）</summary>
        <div v-for="(issue, i) in task.validation_errors" :key="i">
          <code>{{issue.path}}</code> · {{ issue.type === 'assumptions_required' ? '缺少推断前提或未知原因' : issue.type }}
        </div>
      </details>
    </div>
  </section>
</template>
