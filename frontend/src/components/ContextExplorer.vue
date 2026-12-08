<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { errorMessage, get, post } from '../api'
import { resolutionLabels, symbolKinds, type CodeRelation, type CodeSymbol, type DataFlow, type RepositoryContext } from '../context-api'

const props = defineProps<{ jobId: string; status: string; findingId?: string; summary?: Record<string, number | string> }>()
const symbols = ref<CodeSymbol[]>([])
const selected = ref<CodeSymbol>()
const relations = ref<CodeRelation[]>([])
const flows = ref<DataFlow[]>([])
const context = ref<RepositoryContext>()
const query = ref('')
const kind = ref<string>()
const relationKind = ref('call')
const offset = ref(0)
const budget = ref(4096)
const depth = ref(1)
const busy = ref(false)
const error = ref('')
let generation = 0
const ready = computed(() => ['indexed', 'partial'].includes(props.status))
const base = computed(() => '/scans/' + props.jobId)

async function loadSymbols(nextOffset = 0) {
  error.value = ''
  try {
    symbols.value = await get<CodeSymbol[]>(base.value + '/symbols', {
      q: query.value.trim() || undefined, kind: kind.value || undefined, limit: 20, offset: nextOffset,
    })
    offset.value = nextOffset
  } catch (cause) {
    error.value = errorMessage(cause)
  }
}

async function inspect(symbolId?: string) {
  const stamp = ++generation
  busy.value = true
  error.value = ''
  try {
    const request = symbolId
      ? { seed_symbol_ids: [symbolId] }
      : { finding_id: props.findingId }
    const result = await post<RepositoryContext>(base.value + '/context', {
      ...request, token_budget: budget.value, depth: depth.value,
    })
    const anchor = symbolId ?? result.snippets[0]?.symbol_id
    if (!anchor) {
      if (stamp === generation) context.value = result
      return
    }
    const [symbol, edges, paths] = await Promise.all([
      get<CodeSymbol>(base.value + '/symbols/' + anchor),
      get<CodeRelation[]>(base.value + '/relations', { symbol_id: anchor, direction: 'both', kind: relationKind.value, limit: 100 }),
      get<DataFlow[]>(base.value + '/flows', { symbol_id: anchor, finding_id: props.findingId, limit: 20 }),
    ])
    if (stamp !== generation) return
    selected.value = symbol
    context.value = result
    relations.value = edges
    flows.value = paths
  } catch (cause) {
    if (stamp === generation) error.value = errorMessage(cause)
  } finally {
    if (stamp === generation) busy.value = false
  }
}

function expand() {
  depth.value = Math.min(depth.value + 1, 3)
  void inspect(selected.value?.id)
}

watch(() => [props.jobId, props.status, props.findingId], () => {
  generation++
  selected.value = undefined
  context.value = undefined
  if (!ready.value) return
  if (props.findingId) void inspect()
  else void loadSymbols()
}, { immediate: true })

onBeforeUnmount(() => { generation++ })
</script>

<template>
  <section class="panel">
    <h2>仓库上下文</h2>
    <p v-if="!ready" class="subtitle">此任务尚未生成上下文索引。新建静态扫描后可查看符号、调用关系和数据依赖。</p>
    <template v-else>
      <p v-if="summary" class="subtitle">
        符号 {{ summary.symbols ?? 0 }} · 调用 {{ summary.calls ?? 0 }} · 已关联调用 {{ summary.resolved_calls ?? 0 }} · 数据流候选 {{ summary.flows ?? 0 }}
      </p>
      <form v-if="!findingId" class="controls" @submit.prevent="loadSymbols()">
        <el-input v-model="query" maxlength="120" placeholder="搜索符号名称" aria-label="搜索符号" />
        <el-select v-model="kind" clearable placeholder="符号类型" aria-label="符号类型">
          <el-option v-for="(label, key) in symbolKinds" :key="key" :value="key" :label="label" />
        </el-select>
        <el-button native-type="submit">搜索符号</el-button>
      </form>
      <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
      <template v-if="!findingId">
        <el-table :data="symbols" empty-text="暂无匹配的符号">
          <el-table-column label="符号" min-width="220">
            <template #default="{ row }"><el-button link type="primary" @click="inspect(row.id)">{{ row.qualified_name }}</el-button></template>
          </el-table-column>
          <el-table-column label="类型" width="90">
            <template #default="{ row }">{{ symbolKinds[row.kind] ?? row.kind }}</template>
          </el-table-column>
          <el-table-column label="位置" min-width="180">
            <template #default="{ row }"><span class="location">{{ row.file_path }}:{{ row.line }}–{{ row.end_line }}</span></template>
          </el-table-column>
        </el-table>
        <div class="actions pager">
          <el-button :disabled="!offset" @click="loadSymbols(offset - 20)">上一页符号</el-button>
          <el-button :disabled="symbols.length < 20" @click="loadSymbols(offset + 20)">下一页符号</el-button>
        </div>
      </template>
      <template v-if="selected || context">
        <h3>{{ selected?.qualified_name ?? '上下文片段' }}</h3>
        <div class="controls">
          <label :for="'context-budget-' + jobId">Token 预算</label>
          <input :id="'context-budget-' + jobId" v-model.number="budget" class="context-budget" type="number" min="256" max="32000">
          <el-button :loading="busy" @click="inspect(selected?.id)">检索上下文</el-button>
          <el-button :disabled="busy || depth >= 3" @click="expand">扩展上下文</el-button>
          <span class="subtitle">扩展深度 {{ depth }}</span>
        </div>
        <template v-if="context">
          <p class="subtitle">预算使用 {{ context.estimated_tokens }} / {{ context.token_budget }}，按 UTF-8 字节上界估算。</p>
          <el-alert v-for="warning in context.warnings" :key="warning" class="error" :title="warning" type="warning" :closable="false" />
          <pre class="code context-code">{{ context.text || '预算内未获得代码片段，可增大预算继续检索。' }}</pre>
        </template>
        <h3>调用与引用</h3>
        <div class="controls">
          <el-select v-model="relationKind" aria-label="关系类型" @change="inspect(selected?.id)">
            <el-option value="call" label="调用" />
            <el-option value="reference" label="引用" />
            <el-option value="import" label="导入" />
          </el-select>
        </div>
        <el-table :data="relations" empty-text="暂无此类关系">
          <el-table-column label="发生位置" min-width="180">
            <template #default="{ row }"><el-button link @click="inspect(row.source_id)">{{ row.file_path }}:{{ row.line }}</el-button></template>
          </el-table-column>
          <el-table-column label="目标" min-width="200">
            <template #default="{ row }">
              <el-button v-if="row.target_id" link type="primary" @click="inspect(row.target_id)">{{ row.target_name }}</el-button>
              <span v-else>{{ row.target_name }}</span>
            </template>
          </el-table-column>
          <el-table-column label="解析状态" min-width="150">
            <template #default="{ row }">{{ resolutionLabels[row.resolution] ?? row.resolution }}</template>
          </el-table-column>
          <el-table-column label="安全标记" min-width="110">
            <template #default="{ row }">{{ row.security_role ?? '—' }}</template>
          </el-table-column>
        </el-table>
        <h3>Source / Sink 数据流候选</h3>
        <p v-if="!flows.length" class="subtitle">当前索引未建立该符号的 Source / Sink 路径。</p>
        <article v-for="flow in flows" :key="flow.id" class="flow-evidence">
          <strong>{{ flow.category }} · 待人工验证</strong>
          <p v-if="flow.sanitizer_contexts.length" class="subtitle">路径包含 Sanitizer 标记（{{ flow.sanitizer_contexts.join('、') }}），需核对其适用语境。</p>
          <ol>
            <li v-for="step in flow.path" :key="step.id">
              <el-button link @click="inspect(step.source_id)">{{ step.file_path }}:{{ step.line }}</el-button>
              <span>{{ step.security_role ?? step.kind }} · {{ step.target_name }}</span>
            </li>
          </ol>
        </article>
      </template>
      <p v-else-if="busy" class="subtitle">正在检索上下文。</p>
    </template>
  </section>
</template>
