import { defineStore } from 'pinia'
import { ref } from 'vue'
import { get, type Statistics } from './api'

export const useDashboardStore = defineStore('dashboard', () => {
  const statistics = ref<Statistics>()

  async function load() {
    statistics.value = await get<Statistics>('/dashboard')
  }

  return { statistics, load }
})
