// Exercise the real Vue component without opening a browser or calling an API.
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { build } from 'esbuild'
import { parse, compileScript } from '@vue/compiler-sfc'
import { createRenderer, h, ref } from 'vue'

const rootDir = fileURLToPath(new URL('../', import.meta.url))
const output = path.join(rootDir, `.agent-progress-check-${process.pid}.mjs`)
const timers = new Map()
let timerId = 0
const originalSet = globalThis.setTimeout, originalClear = globalThis.clearTimeout
let deferA = false, releaseA
const calls = []
const phases = ['recon', 'threat_model', 'baseline', 'plan', 'investigate', 'challenge', 'reflection', 'publish', 'report']
  .map((key, index) => ({ key, label: key, description: 'phase', status: index < 4 ? 'completed' : index === 4 ? 'running' : 'pending',
    tasks: { total: 40, pending: 40, running: 0, completed: 0, failed: 0, cancelled: 0 } }))
function view(id) {
  return { run_id: id, status: 'running', simulation: false, phase: 'investigate', phase_label: '主动调查', phase_number: 5,
    phases, headline: 'ROOT-' + id, elapsed_seconds: 10, last_activity_at: '2026-12-10T00:00:00Z', idle_seconds: 0,
    active_work: [], next_work: null, baseline_calls: 1, baseline_call_limit: 1000, investigation_calls: 1,
    investigation_call_limit: 2000, coverage: null, issues: [] }
}
globalThis.__auditGet = async (url, params = {}) => {
  calls.push(url)
  const id = url.split('/')[3]
  if (url.endsWith('/progress')) {
    if (id === 'A' && deferA) {
      deferA = false
      return new Promise(resolve => { releaseA = () => resolve({ ...view('A'), headline: 'STALE-A' }) })
    }
    return view(id)
  }
  if (url.endsWith('/tasks')) {
    const offset = params.after ? Number(params.after.split('-').at(-1)) + 1 : 0
    return Array.from({ length: 20 }, (_, i) => ({ id: id + '-' + (i + offset), kind: 'investigate', status: 'pending', checkpoint_revision: 0, error_code: null }))
  }
  if (url.endsWith('/results')) {
    const record = params.group === 'no_issue'
    return {counts:{risk:1,pending:1,no_issue:1},total:1,offset:0,items:[{
      id:id+(record?'-record':'-risk'),group:record?'no_issue':'pending',group_label:record?'本次未发现安全问题':'待人工审核',
      title:record?'非漏洞调查记录标题':'需要突出的漏洞标题',summary:record?'调查记录不进入风险清单。':'简短中文漏洞总结。',
      recommendation:'修复建议',category:'权限安全',severity:'high',cvss:record?null:{score:8.1,vector:'CVSS:3.1/fixture'},
      confidence:0.8,file_path:'src/a.java',line:1,finding_id:null,challenge_label:'独立复核支持',localized:true,
    }]}
  }
  return []
}
let app
try {
  await build({ entryPoints: [path.join(rootDir, 'src/components/AgentV2Panel.vue')], outfile: output,
    bundle: true, format: 'esm', platform: 'node', packages: 'external', logLevel: 'silent', plugins: [{ name: 'component-check', setup(b) {
      b.onResolve({ filter: /\/api$/ }, () => ({ path: 'mock-api', namespace: 'mock' }))
      b.onLoad({ filter: /.*/, namespace: 'mock' }, () => ({ contents: 'export const get=(...a)=>globalThis.__auditGet(...a);export const post=async()=>({});export const errorMessage=e=>String(e);export const formatTime=x=>x;export const severityLabels={critical:"严重",high:"高危",medium:"中危",low:"低危"};', loader: 'js' }))
      b.onLoad({ filter: /\.vue$/ }, async args => {
        const { descriptor } = parse(await fs.readFile(args.path, 'utf8'), { filename: args.path })
        return { contents: compileScript(descriptor, { id: args.path, inlineTemplate: true }).content, loader: 'ts', resolveDir: path.dirname(args.path) }
      })
    } }] })
  const { default: Panel } = await import(pathToFileURL(output))
  const node = (tag, text = '') => ({ tag, text, children: [], props: {}, parent: null })
  const renderer = createRenderer({
    createElement: tag => node(tag), createText: text => node('#text', text), createComment: text => node('#comment', text),
    setText: (n, text) => { n.text = text }, setElementText: (n, text) => { n.text = text; n.children = [] },
    patchProp: (n, key, _previous, value) => { n.props[key] = value }, parentNode: n => n.parent,
    nextSibling: n => n.parent?.children[n.parent.children.indexOf(n) + 1] ?? null,
    insert: (n, p, anchor) => {
      if (n.parent) { const i = n.parent.children.indexOf(n); if (i >= 0) n.parent.children.splice(i, 1) }
      n.parent = p; const i = p.children.indexOf(anchor); p.children.splice(i < 0 ? p.children.length : i, 0, n)
    },
    remove: n => { if (n.parent) { const i = n.parent.children.indexOf(n); if (i >= 0) n.parent.children.splice(i, 1) } },
  })
  globalThis.setTimeout = (fn, ms) => { assert.equal(ms, 5000); timers.set(++timerId, fn); return timerId }
  globalThis.clearTimeout = id => timers.delete(id)
  const selected = ref('A'), root = node('root')
  app = renderer.createApp({ setup: () => () => h(Panel, { runId: selected.value, status: 'running' }) })
  app.config.warnHandler = () => {} // Element Plus controls are opaque host nodes in this renderer.
  app.mount(root)
  const flush = async () => { for (let i = 0; i < 40; i++) await Promise.resolve() }
  const nodes = n => [n, ...n.children.flatMap(nodes)], text = n => n.text + n.children.map(text).join('')
  await flush(); assert(text(root).includes('ROOT-A'))
  assert(text(root).includes('需要突出的漏洞标题') && text(root).includes('简短中文漏洞总结。'))
  assert(!text(root).includes('非漏洞调查记录标题'), 'non-issue records must not appear in the default risk group')
  const records=nodes(root).find(n=>n.tag==='button'&&text(n).includes('未发现安全问题的记录'))
  assert(records);records.props.onClick();await flush()
  assert(text(root).includes('非漏洞调查记录标题')&&!text(root).includes('需要突出的漏洞标题'))
  const more = nodes(root).find(n => n.tag === 'el-button' && text(n).includes('更多任务'))
  assert(more); await more.props.onClick(); await flush()
  assert.equal(nodes(root).filter(n => n.tag === 'li' && text(n).includes('Checkpoint')).length, 40)
  assert(timers.size > 0, 'pagination must leave overview polling scheduled')
  const tick = () => { for(const [id,fn] of [...timers]) if(timers.delete(id)) fn() }
  tick(); await flush(); assert(calls.filter(x => x.endsWith('/progress')).length >= 2)
  assert.equal(nodes(root).filter(n => n.tag === 'li' && text(n).includes('Checkpoint')).length, 40, 'poll must preserve expanded pages')
  deferA = true; tick(); await flush(); assert(releaseA)
  selected.value = 'B'; await flush(); assert(text(root).includes('ROOT-B'))
  releaseA(); await flush(); assert(!text(root).includes('STALE-A'), 'late old audit response must be ignored')
  app.unmount(); app = null; assert.equal(timers.size, 0)
  console.log('PASS: pagination, continuing overview polling, stale-response isolation and timer cleanup.')
} finally {
  if (app) app.unmount()
  globalThis.setTimeout = originalSet; globalThis.clearTimeout = originalClear
  await fs.rm(output, { force: true }); delete globalThis.__auditGet
}
