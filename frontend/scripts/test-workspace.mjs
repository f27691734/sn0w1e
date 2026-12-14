// Run after npm run build, with Playwright and Chromium. No live API or credentials.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright')
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH })
const origin = 'http://console.test'
const id = 'd27abed7-05e0-4a9a-8072-6324c46a52a0'
const state = {
  phase: 3, status: 'phase_3_completed', identity: { simulation: false, model: 'test' },
  request: { execution_kind: 'full_audit', policy: { trace_enabled: false } },
}
const row = { id, state, project_name: '订单中心', created_at: new Date().toISOString() }
const items = ['审核事项一', '审核事项二'].map((title, i) => ({
  title, id: 'item-' + i, review: 'pending', history: [], confidence: 0.7, severity: 'medium',
  revision: 1, location: { path: 'Example.java', start_line: 1, end_line: 3 },
}))
try {
  const page = await browser.newPage({ locale: 'zh-CN' })
  page.setDefaultTimeout(5000)
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  let reader = false, upload, query, review
  const errors = []
  page.on('pageerror', e => { console.error(e); errors.push(e.message) })
  await page.route('**/*', async route => {
    const req = route.request()
    const url = new URL(req.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/v1/')) {
      const file = req.resourceType() === 'document' ? 'index.html' : url.pathname.slice(1)
      return route.fulfill({ path: fileURLToPath(new URL('../dist/' + file, import.meta.url)) })
    }
    const key = url.pathname.split('/').pop()
    if (key === 'operations') query = url.searchParams
    if (key === 'uploads') upload = req.postDataBuffer().toString()
    if (key === 'reviews') review = req.postDataJSON()
    const data = {
      access: { role: reader ? 'reader' : 'local', enabled: reader, trace: !reader, review: !reader },
      statistics: { model: { phase_3_completed: 1 }, simulation: {} },
      operations: [row], uploads: { id }, reviews: {},
      [id]: { state, coverage_ready: false, work: { artifact_errors: [] } },
      events: { entries: [] }, artifacts: { entries: [] },
      report: { items, phase: 3, can_review: !reader, tasks: [], total: 2, warnings: [], finished: true,
        review_counts: { pending: 2 }, next_cursor: null, checks: {} },
      'item-1': { draft: { title: items[1].title, assumptions: [], unknowns: [], evidence_ids: [] },
        code_excerpt: '<img src=x>', classification_notes: [] },
    }[key]
    if (!data) errors.push(url.pathname)
    await route.fulfill({ json: { data } })
  })
  const button = name => page.getByRole('button', { name, exact: true })
  const nav = name => page.getByRole('navigation').getByRole('link', { name, exact: true })
  await page.goto(origin)
  await button('7 天').click()
  assert.equal(await button('7 天').getAttribute('aria-pressed'), 'true')
  await button('深色模式').click()
  await button('切换导航').click()
  await page.reload()
  await page.locator('html.dark .layout.compact').waitFor()
  await button('切换导航').click()
  await page.keyboard.press('Control+k')
  await page.keyboard.insertText('订单')
  await page.keyboard.press('Enter')
  await page.waitForURL('**/scans?q=*')
  await page.locator('.taskrows .item').waitFor()
  assert.equal(query.get('q'), '订单')
  await nav('新建扫描').click()
  const file = page.locator('#zip')
  await file.setInputFiles({ name: 'bad.txt', mimeType: 'text/plain', buffer: Buffer.from('bad') })
  await page.getByText(/请选择一个非空 ZIP/).waitFor()
  await file.setInputFiles({ name: 'demo.zip', mimeType: 'application/zip', buffer: Buffer.from('fixture') })
  assert.equal(await page.locator('#name').inputValue(), 'demo')
  await button('模拟运行').click()
  await page.locator('.el-select').click()
  await page.getByRole('option', { name: '仅信息收集' }).click()
  assert.equal(await page.locator('.stage.omit').count(), 2)
  await button('启动模拟运行').click()
  await page.waitForURL('**/operations/' + id)
  for (const [field, value] of Object.entries({
    project_name: 'demo', execution_mode: 'simulation', execution_scope: 'information_collection', trace_enabled: 'false',
  })) assert.ok(upload.includes('name="' + field + '"\r\n\r\n' + value + '\r\n'), field)

  // The mock always returns the same completed task, independently of the upload.
  await nav('审核与报告').click()
  await page.locator('.taskrows .item').waitFor()
  assert.equal(query.get('status'), 'phase_3_completed')
  await page.locator('.taskrows .item').click()
  await page.waitForURL('**/operations/' + id + '#report')
  await page.getByText(items[1].title, { exact: true }).click()
  await button('查看证据与修复建议').click()
  await page.locator('#record').waitFor()
  assert.equal(await page.locator('#record pre').first().textContent(), '<img src=x>')
  assert.equal(await page.locator('#record img').count(), 0)
  await button('收起证据').click()
  await button('人工审核').click()
  await page.locator('.decision .el-select').click()
  await page.getByRole('option', { name: '已确认' }).click()
  await page.locator('.decision textarea').fill('测试备注')
  await button('保存审核').click()
  await page.locator('.decision').waitFor({ state: 'hidden' })
  assert.deepEqual(review, { note: '测试备注', verdict: 'confirmed', revision: 1 })
  reader = true
  await page.setViewportSize({ width: 360, height: 800 })
  await page.reload()
  await page.locator('.review-grid').waitFor()
  assert.equal(await button('人工审核').count(), 0)
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await button('切换导航').click()
  assert.equal(await nav('新建扫描').count(), 0)
  await page.goto(origin + '/scans/new')
  await page.getByText('当前账号仅可查看任务').waitFor()
  assert.equal(await page.locator('#zip').count(), 0)
  assert.deepEqual(errors, [])
  console.log('PASS: navigation, theme, search, upload form, review, evidence escaping and reader permissions')
} finally { await browser.close() }
