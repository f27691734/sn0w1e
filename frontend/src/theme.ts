import { ref, watchEffect } from 'vue'

// Embedded and private browsers can deny storage. Keep preferences in memory there.
export function preference(name: string, on: string, off: string) {
  const value = ref(false)
  try { value.value = localStorage.getItem(name) === on } catch { /* Optional storage */ }
  watchEffect(() => {
    const option = value.value ? on : off
    try { localStorage.setItem(name, option) } catch { /* Session only */ }
  })
  return value
}

export const dark = preference('audit.theme', 'dark', 'light')
watchEffect(() => { document.documentElement.classList.toggle('dark', dark.value) })
