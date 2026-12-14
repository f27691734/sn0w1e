<script setup lang="ts">
import { ref, watch } from 'vue'
import { errorMessage, get } from '../api'
const props=defineProps<{id:string;status:string}>()
type Stats=Record<string,number>
const data=ref<{estimate?:{amount?:string;currency?:string;unavailable?:string};totals:Stats;phases:Record<string,Stats>;model_attempts:number;max_model_attempts:number;snapshot_sha256:string;versions:{phase:number;hash:string}[]}>()
const error=ref('')
let serial=0
async function load(){
  const ticket=++serial
  try {
    const result=await get<NonNullable<typeof data.value>>('/security-agent/operations/'+props.id+'/metrics')
    if(ticket===serial){data.value=result;error.value=''}
  }catch(e){if(ticket===serial)error.value=errorMessage(e)}
}
watch(()=>props.status,load,{immediate:true})
</script>
<template>
  <section class="panel">
    <div class="actions"><h2>模型用量与运行质量</h2><el-button @click="load">刷新统计</el-button></div>
    <el-alert v-if="error" type="error" :title="error"/>
    <template v-if="data">
      <div class="metrics">
        <div class="metric">已占用调用预算<strong>{{ data.model_attempts }} / {{ data.max_model_attempts }}</strong></div>
        <div class="metric">输入 Token<strong>{{ data.totals.prompt_tokens?.toLocaleString() ?? '—' }}</strong></div>
        <div class="metric">输出 Token<strong>{{ data.totals.completion_tokens?.toLocaleString() ?? '—' }}</strong></div>
        <div class="metric">累计模型耗时<strong>{{ data.totals.responses ? (data.totals.elapsed_ms/1000).toFixed(1)+' s':'—' }}</strong></div>
      </div>
      <p class="subtitle">收到 {{ data.totals.metered||0 }} 次完整用量 · 缓存命中 {{ data.totals.cached_tokens?.toLocaleString() ?? '—' }} Token · 未上报的用量不计入合计。</p>
      <p v-if="data.estimate">仅按已上报用量与当前单价估算 · {{ data.estimate.unavailable || (data.estimate.amount+' '+data.estimate.currency) }}</p>
      <p>工具调用 {{ data.totals.tools||0 }} · 失败或拒绝 {{ data.totals.tool_failures||0 }} · 截断 {{ data.totals.truncated||0 }} · 重复 {{ data.totals.tool_repeated||0 }} · 传输重试 {{ data.totals.model_retry||0 }} · 已安排格式纠正 {{ data.totals.format_correction_scheduled||0 }}</p>
      <details><summary>按阶段查看统计与版本</summary>
        <p v-for="(v,k) in data.phases" :key="k">阶段 {{ k }} · 预留 {{ v.attempts||0 }} 次 · 工具 {{ v.tools||0 }} 次 · 累计压缩 {{ (v.bytes_saved||0).toLocaleString() }} B · 平均首片 {{ v.stream_starts ? Math.round(v.first_chunk_ms/v.stream_starts)+' ms':'—' }}</p>
        <p class="location">快照 {{ data.snapshot_sha256 }}</p>
        <p v-for="v in data.versions" :key="v.phase" class="location">阶段 {{ v.phase }} 清单 {{ v.hash }}</p>
      </details>
    </template>
  </section>
</template>
