<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { LineChart } from 'echarts/charts'
import { GridComponent, TooltipComponent } from 'echarts/components'
import { init, use, type EChartsType } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { access, get, errorMessage, findingTypeLabels, severityLabels } from '../api'
import { useDashboardStore } from '../store'

use([LineChart, GridComponent, TooltipComponent, CanvasRenderer])

const legacy = ['local','admin'].includes(access.role)
const store = useDashboardStore()
const chartElement = ref<HTMLElement>()
const error = ref('')
let chart: EChartsType | undefined
let observer: ResizeObserver | undefined

onMounted(async () => {
  try {
    if (!legacy) return
    await store.load()
    await nextTick()
    if (!chartElement.value || !store.statistics) return
    chart = init(chartElement.value)
    const trend = store.statistics.trend
    chart.setOption({
      grid: { top: 24, right: 20, bottom: 32, left: 34 },
      tooltip: { trigger: 'axis', renderMode: 'richText' },
      xAxis: { type: 'category', boundaryGap: false, data: trend.map(point => point.date.slice(5)) },
      yAxis: { type: 'value', minInterval: 1 },
      series: [{ type: 'line', name: '扫描任务', data: trend.map(point => point.count),
        itemStyle: { color: '#565be7' }, areaStyle: { color: 'rgba(86,91,231,.13)' } }],
    })
    observer = new ResizeObserver(() => chart?.resize())
    observer.observe(chartElement.value)
  } catch (cause) {
    error.value = errorMessage(cause)
  }
})

onBeforeUnmount(() => {
  observer?.disconnect()
  chart?.dispose()
})
</script>

<template>
  <template v-if="legacy">
  <el-alert v-if="error" class="error" :title="error" type="error" :closable="false" />
  <div v-else-if="store.statistics">
    <section class="metrics" aria-label="审计统计">
      <div class="metric">扫描任务<strong>{{ store.statistics.jobs }}</strong></div>
      <div class="metric">已完成<strong>{{ store.statistics.job_statuses.completed ?? 0 }}</strong></div>
      <div class="metric">运行中<strong>{{ (store.statistics.job_statuses.running ?? 0) + (store.statistics.job_statuses.queued ?? 0) }}</strong></div>
      <div class="metric">安全发现<strong>{{ store.statistics.findings }}</strong></div>
    </section>
    <section class="panel">
      <h2>近 14 天扫描趋势（UTC）</h2>
      <div ref="chartElement" class="chart" role="img" aria-label="近 14 天每日扫描任务数量"></div>
    </section>
    <div class="split">
      <section class="panel">
        <h2>严重程度</h2>
        <dl class="breakdown">
          <div v-for="(label, key) in severityLabels" :key="key">
            <dt>{{ label }}</dt><dd>{{ store.statistics.severities[key] ?? 0 }}</dd>
          </div>
        </dl>
      </section>
      <section class="panel">
        <h2>发现类型</h2>
        <dl class="breakdown">
          <div v-for="(label, key) in findingTypeLabels" :key="key">
            <dt>{{ label }}</dt><dd>{{ store.statistics.finding_types[key] ?? 0 }}</dd>
          </div>
        </dl>
      </section>
    </div>
  </div>
  <el-skeleton v-else animated :rows="8" />
</template>
</template>
<style scoped>
.chart { height: 250px; width: 100% }
</style>
