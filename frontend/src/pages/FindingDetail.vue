<script setup lang="ts">
import { onMounted, ref } from 'vue'
import ContextExplorer from '../components/ContextExplorer.vue'
import AgentAudits from '../components/AgentAudits.vue'
import VerificationPanel from '../components/VerificationPanel.vue'
import { useRoute } from 'vue-router'
import { errorMessage, formatTime, get, post, reviewLabels, severityLabels, type FindingDetail, type ReviewStatus, type Job } from '../api'

const id = String(useRoute().params.id)
const finding = ref<FindingDetail>()
const scan = ref<Job>()
const presentation = ref<{title:string;summary:string;recommendation:string}>()
const note = ref('')
const error = ref('')
const busy = ref(false)

async function load() {
  finding.value = await get<FindingDetail>('/findings/' + id)
  scan.value = await get<Job>('/scans/' + finding.value.job_id)
  if (finding.value.engine === 'ai') {
    try { presentation.value = (await get<Record<string,{title:string;summary:string;recommendation:string}>>('/agent-v2/finding-presentations',{ids:id}))[id] }
    catch { presentation.value = undefined }
  }
}

async function review(status: ReviewStatus) {
  busy.value = true
  error.value = ''
  try {
    await post('/findings/' + id + '/reviews', { status, note: note.value })
    note.value = ''
    await load()
  } catch (cause) {
    error.value = errorMessage(cause)
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  try {
    await load()
  } catch (cause) {
    error.value = errorMessage(cause)
  }
})
</script>

<template>
  <RouterLink class="back" to="/findings">← 返回漏洞列表</RouterLink>
  <header class="page-header">
    <div>
      <h1>{{ presentation?.title ?? finding?.title ?? '发现详情' }}</h1>
      <p v-if="finding" class="subtitle location">{{ finding.file_path }}:{{ finding.line }}</p>
    </div>
    <RouterLink v-if="finding" class="el-button" :to="'/scans/' + finding.job_id">查看所属任务</RouterLink>
  </header>
  <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
  <template v-if="finding">
    <section class="panel">
      <div class="actions">
        <el-tag>{{ severityLabels[finding.severity] }}</el-tag>
        <el-tag type="info">{{ finding.engine === 'ai' ? 'AI' : finding.engine === 'semgrep' ? 'Semgrep' : 'Mock' }}</el-tag>
        <el-tag>{{ finding.analysis_kind === 'standards' ? '安全规范检查' : '漏洞候选挖掘' }}</el-tag>
        <el-tag type="info">置信度 {{ Math.round(finding.confidence * 100) }}%</el-tag>
        <el-tag type="success">{{ reviewLabels[finding.status] }}</el-tag>
      </div>
      <p v-if="finding.rule_id" class="location">规则 {{ finding.rule_id }} · {{ finding.cwe }}</p>
      <p v-if="presentation"><strong>漏洞总结：</strong>{{ presentation.summary }}</p>
      <details v-if="presentation"><summary>原始调查与描述（保留供追溯）</summary><p>{{ finding.description }}</p></details>
      <p v-else>{{ finding.description }}</p>
      <h2>修复建议</h2>
      <p>{{ presentation?.recommendation ?? finding.recommendation }}</p>
    </section>
    <section class="panel">
      <h2>代码证据</h2>
      <details v-for="(item,index) in finding.evidence" :key="item.file_path + ':' + item.line" :open="index===0">
        <summary class="location">{{ item.file_path }}:{{ item.line }}</summary>
        <pre class="code">{{ item.snippet }}</pre>
      </details>
    </section>
    <ContextExplorer v-if="scan && finding.engine !== 'mock'" :job-id="scan.id" :status="scan.context_status" :finding-id="finding.id" />
    <details v-if="finding.engine !== 'mock'"><summary>原始 AI 调查记录</summary><AgentAudits :job-id="finding.job_id" :ready="true" :finding-id="finding.id" /></details>
    <VerificationPanel v-if="finding.engine !== 'mock'" :finding-id="finding.id" :review-status="finding.status" />
    <section class="panel">
      <h2>人工审核</h2>
      <el-form label-position="top" @submit.prevent>
        <el-form-item label="审核备注">
          <el-input v-model="note" type="textarea" maxlength="2000" :rows="3" show-word-limit />
        </el-form-item>
        <div class="actions">
          <el-button type="primary" :disabled="busy" @click="review('confirmed')">确认发现</el-button>
          <el-button :disabled="busy" @click="review('false_positive')">标记误报</el-button>
          <el-button :disabled="busy || (!note.trim() && finding.status === 'pending')" @click="review(note.trim() ? finding.status : 'pending')">
            {{ note.trim() ? '添加备注' : '恢复待审核' }}
          </el-button>
        </div>
      </el-form>
      <p v-if="!finding.reviews.length" class="subtitle">暂无审核记录。</p>
      <div v-for="item in finding.reviews" :key="item.id">
        <p><strong>{{ reviewLabels[item.status] }}</strong> · {{ formatTime(item.created_at) }}</p>
        <p v-if="item.note">{{ item.note }}</p>
      </div>
    </section>
  </template>
</template>
