// Run after frontend build. Set PLAYWRIGHT_MODULE and CHROMIUM_PATH for local tooling.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, extname, sep } from 'node:path';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const dist = fileURLToPath(new URL('../frontend/dist/', import.meta.url));
const server = createServer(async (req, res) => {
  try {
    const name = new URL(req.url, 'http://local').pathname;
    const path = name.startsWith('/assets/') ? resolve(dist, '.' + name) : resolve(dist, 'index.html');
    if (!path.startsWith(resolve(dist) + sep)) throw new Error('invalid path');
    const content = await readFile(path);
    res.setHeader('Content-Type', ({ '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html' })[extname(path)] || 'application/octet-stream');
    res.end(content);
  } catch { res.writeHead(404); res.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH, args: ['--no-sandbox'] });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const id = '11111111-1111-4111-8111-111111111111';
  const common = { phase: 1, session_id: 'session-fixture', simulation: true, created_at: '2026-12-11T08:00:00Z' };
  const entry = (id, kind, payload) => ({ ...common, id, kind, payload });
  const first = [
    entry(1, 'model_request', { format: 'openai_http', request: { model: 'fixture', messages: [{ role: 'system', content: '系统指令内容' }, { role: 'assistant', content: '<img src="bad" onerror="alert(1)">历史回复' }], tools: [] } }),
    entry(2, 'model_response', { format: 'openai_http', status_code: 200, body_complete: true, body: JSON.stringify({ choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: '```json\n{"结果":"模型正文"}\n```' } }] }) }),
    entry(3, 'tool_result', { tool_id: 'read_metadata', call_id: 'call-1', status: 'complete', data: { answer: '工具内容' } }),
    entry(4, 'model_response', { role: 'assistant', content: '模拟格式响应' }),
    entry(5, 'model_response', { format: 'openai_http', status_code: 500, body_complete: false, body: '模型服务错误' }),
  ];
  const second = [entry(6, 'model_response', { format: 'openai_http', status_code: 200, body_complete: true, body: JSON.stringify({ choices: [{ finish_reason: 'tool_calls', message: { content: null, tool_calls: [{ id: 'call-2', function: { name: 'get_metadata', arguments: '{"limit":2}' } }] } }] }) })];
  let mode = 'normal';
  let retried = false; let synthesis=false; const posted = [];
  const seenCursors = [];
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url());
    let data;
    if(route.request().method()==='POST'){ posted.push(url.pathname); retried=true; return route.fulfill({status:202,json:{data:{dispatched:true}}}); }
    if (url.pathname.endsWith('/access')) data={enabled:false,role:'local',trace:true};
    else if (url.pathname.endsWith('/metrics')) data={totals:{},phases:{},versions:[]};
    else if (url.pathname.endsWith('/report')) data={items:[],total:0,warnings:[],tasks:[],review_counts:{},checks:{}};
    else if(url.pathname.endsWith('/phase-1/tasks')) data={items:retried?[]:[{session_id:'session-fixture',status:'failed',task_id:'failed-fixture',category:'metadata',first:0,end:22,error_code:'recon_source_not_disclosed',validation_errors:[{path:'source_reference_ids',type:'recon_source_not_disclosed'}],repair_attempts:2,model_attempts:5}],next_cursor:null,total:retried?0:1};
    else if (url.pathname.endsWith('/trace')) {
      const key = url.searchParams.get('latest') === 'true' ? 'before' : 'after';
      seenCursors.push(url.searchParams.get(key));
      if (mode === 'error') return route.fulfill({ status: 409, json: { error: { message: '对话记录未开启' } } });
      if (mode === 'slow') await new Promise(done => setTimeout(done, 300));
      const after = Number(url.searchParams.get(key) || 0);
      data = { entries: mode === 'empty' ? [] : after === 0 ? first : second, [key === 'before' ? 'next_before' : 'next_after']: mode === 'empty' || after > 0 ? null : 5, trace_truncated: mode !== 'empty' };
    } else if (url.pathname.endsWith('/events')) {
      data = {entries: [
        entry(8, 'trace_rotated', {evicted: 5}),
        entry(7, 'format_correction_scheduled', {reason:'json_invalid',limit:1}),
      ], next_before:null};
    } else if (url.pathname.endsWith('/artifacts')) data = { entries: [] };
    else if (mode === 'repair' && !retried) data = {
      profile_saved:true,
      state:{phase:1,status:'paused',error_code:'artifact_contract_failed',identity:{model:'fixture',simulation:true},
        request:{execution_kind:'full_audit',policy:{trace_enabled:true}}},
      work:{status:'paused',artifact_errors:[{path:'stages/phase-1/project-profile.md',code:'artifact_section_missing',section:'Facts'},
        {path:'stages/phase-1',code:'repeated_tool_budget_exhausted'}]},
      recon_tasks:{complete:11,total:11,failed:0},threat_tasks:{complete:0,total:0,failed:0}
    };
    else if (mode === 'submission') data = {
      can_retry_synthesis:true, profile_saved:true, submission_failure:{issues:[{field:'submission',type:'json_invalid'}]},
      state:{phase:1,status:'failed',error_code:'stage_submission_invalid',identity:{model:'fixture',simulation:true},
        request:{execution_kind:'full_audit',policy:{trace_enabled:true}}},
      work:{status:'failed',artifact_errors:[]},recon_tasks:{complete:11,total:11,failed:0},threat_tasks:{complete:0,total:0,failed:0}
    };
    else if(synthesis) data={can_retry_synthesis:!retried,model_failure:{http_status:503},state:{phase:1,status:retried?'running':'failed',error_code:retried?null:'model_request_failed',identity:{model:'fixture',simulation:true},request:{execution_kind:'full_audit',policy:{trace_enabled:true}}},work:{artifact_errors:[]},recon_tasks:{complete:11,total:11,failed:0},threat_tasks:{complete:0,total:0,failed:0}};
    else data = { state: { phase: 1, status: retried?'running':'paused', error_code:retried?null:'recon_tasks_incomplete', identity: { model: 'trace-fixture', simulation: true }, request: { execution_kind: 'full_audit', policy: { trace_enabled: true } } }, work: { artifact_errors: [] }, recon_tasks: { complete: 1, total: 11, failed: 10 }, threat_tasks: { complete: 0, total: 0, failed: 0 } };
    await route.fulfill({ json: { data } });
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/operations/${id}`);
  await page.getByRole('region',{name:'信息收集失败恢复'}).waitFor();
  assert.equal(await page.getByRole('button',{name:'继续',exact:true}).count(),0);
  await page.getByText('模型引用了未经完整读取的来源',{exact:true}).waitFor();
  await page.getByText('校验字段 source_reference_ids：recon_source_not_disclosed',{exact:true}).waitFor();
  await page.getByText(/已安排一次格式纠正.*json_invalid/).waitFor();
  assert.equal(await page.getByText(/更新对话留存/).count(), 0);
  await page.getByText('显示全部调用和检查点', {exact:true}).click();
  await page.getByText(/更新对话留存/).waitFor();
  await page.getByText('显示全部调用和检查点', {exact:true}).click();
  const panel = page.getByRole('region', { name: '模型对话查看器' });
  const open = async () => {
    await page.getByRole('button', { name: '查看模型对话', exact: true }).click();
    await panel.waitFor();
  };
  await open();
  const request = panel.locator('details.trace-card').nth(0);
  const response = panel.locator('details.trace-card').nth(1);
  assert.equal(await panel.locator('details.trace-card[open]').count(), 0);
  await request.locator(':scope > summary').click();
  await request.getByText('发送给大模型的请求', { exact: true }).waitFor();
  await request.getByText('消息 1 · 系统指令', { exact: true }).click();
  await request.getByText('系统指令内容', { exact: true }).waitFor();
  await request.getByText('消息 2 · 历史模型消息', { exact: true }).click();
  assert.equal(await page.locator('img[src="bad"]').count(), 0);
  await request.locator(':scope > summary').click();
  await request.locator('.trace-body').waitFor({ state: 'detached' });
  await response.locator(':scope > summary').click();
  await response.getByText('响应正文 · 展开 / 收起', { exact: true }).click();
  assert.match(await response.innerText(), /模型正文/);
  await response.getByText('响应正文 · 展开 / 收起', { exact: true }).click();
  assert.equal(await response.locator('.trace-message').first().getAttribute('open'), null);
  const tool = panel.locator('details.trace-card').nth(2);
  await tool.locator(':scope > summary').click();
  await tool.getByText('工具执行结果（不是大模型响应）', { exact: true }).waitFor();
  const mock = panel.locator('details.trace-card').nth(3);
  await mock.locator(':scope > summary').click();
  await mock.getByText('响应正文 · 展开 / 收起', { exact: true }).click();
  await mock.getByText('模拟格式响应', { exact: true }).waitFor();
  const failed = panel.locator('details.trace-card').nth(4);
  await failed.locator(':scope > summary').click();
  await failed.getByText('HTTP 状态：500', { exact: true }).waitFor();
  await failed.getByText('未解析出常规消息，请展开原始记录检查响应体或错误信息。', { exact: true }).waitFor();
  await panel.getByRole('button', { name: '收起全部记录', exact: true }).click();
  assert.equal(await panel.locator('details.trace-card[open]').count(), 0);
  await panel.getByRole('button', { name: '下一页', exact: true }).click();
  await panel.getByText('第 2 页 · 当前 1 条', { exact: true }).waitFor();
  const calls = panel.locator('details.trace-card');
  await calls.locator(':scope > summary').click();
  await calls.getByText('模型请求调用工具 · get_metadata · call-2', { exact: true }).click();
  assert.match(await calls.innerText(), /"limit":2/);
  await panel.getByRole('button', { name: '上一页', exact: true }).click();
  await panel.getByText('第 1 页 · 当前 5 条', { exact: true }).waitFor();
  await page.getByRole('button', { name: '收起模型对话', exact: true }).click();
  await panel.waitFor({ state: 'detached' });
  await open();
  await panel.getByRole('button', { name: '关闭对话面板', exact: true }).click();
  await panel.waitFor({ state: 'detached' });
  mode = 'empty'; await open();
  await panel.getByText('当前没有已保存的对话记录。', { exact: true }).waitFor();
  mode = 'error'; await panel.getByRole('button', { name: '刷新当前页', exact: true }).click();
  await panel.getByText('对话记录未开启', { exact: true }).waitFor();
  await panel.getByRole('button', { name: '关闭对话面板', exact: true }).click();
  mode = 'slow'; await open();
  await panel.getByRole('button', { name: '关闭对话面板', exact: true }).click();
  await page.waitForTimeout(500);
  assert.equal(await panel.count(), 0);
  assert(seenCursors.includes('5'));
  assert.deepEqual(errors, []);
  await page.setViewportSize({ width: 390, height: 844 });
  mode = 'normal'; await open();
  await panel.getByText('第 1 页 · 当前 5 条', { exact: true }).waitFor();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  if (process.env.TRACE_UI_SCREENSHOT) await page.screenshot({ path: process.env.TRACE_UI_SCREENSHOT, fullPage: true });
  await page.getByRole('button',{name:'重试该子任务',exact:true}).click();
  await page.getByText('已提交该子任务重试；已成功结果保持不变。完成后会自动检查阶段门禁。',{exact:true}).waitFor();
  assert.deepEqual(posted,[`/api/v1/security-agent/operations/${id}/phase-1/tasks/failed-fixture/retry`]);
  synthesis=true;retried=false;
  await page.reload();
  await page.getByText('子任务已全部通过。阶段完成还需保存项目画像并校验五份产物。',{exact:true}).waitFor();
  await page.getByText('模型服务或网关返回 HTTP 503，请检查服务状态。',{exact:true}).waitFor();
  await page.getByRole('button',{name:'重试主汇总调用（保留子任务）',exact:true}).click();
  await page.getByRole('heading',{name:'执行中',exact:true}).waitFor();
  assert.equal(posted.at(-1),`/api/v1/security-agent/operations/${id}/retry-synthesis`);
  mode='submission';
  await page.reload();
  await page.getByText('子任务已全部通过。项目画像已保存，阶段完成还需通过文档校验。',{exact:true}).waitFor();
  await page.getByText('submission · json_invalid',{exact:true}).waitFor();
  await page.getByRole('button',{name:'重试阶段提交（保留草稿和子任务）',exact:true}).waitFor();
  assert.equal(await page.getByText(/最近模型调用诊断/).count(), 0);
  mode='repair'; retried=false;
  await page.reload();
  await page.getByText('## Facts',{exact:true}).waitFor();
  assert.equal(await page.getByRole('button',{name:'继续',exact:true}).count(),0);
  await page.getByText(/相同工具请求超过次数限制/).waitFor();
  await page.getByText('stages/phase-1/project-profile.md',{exact:true}).waitFor();
  assert.deepEqual(errors, []);
  console.log('PASS: document repair, event filtering, draft retry, request/response/tool labels, nested and global collapse, both close controls, pagination, HTTP/mock/error/partial/empty states, late replies, text escaping and mobile layout.');
} finally {
  await browser.close();
  await new Promise(done => server.close(done));
}
