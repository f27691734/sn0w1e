# AI Security Audit 前端工作台

适用于已经运行三阶段 AI 审计服务、以 `application/frontend` 挂载站点的离线部署。概览、任务、审核和报告均沿用现有 API。图标、样式和图表随包提供，内网无需访问 CDN。

## 离线安装

下载 Release 中的 `ai-security-audit-frontend.tar.gz` 到部署根目录。保留原有目录与正在运行的容器，确认当前没有其他人执行升级。先保存未提交的审核备注。

```bash
(
  set -eu
  cd /data_disk/w00918904/sn0w1e
  stage=$(mktemp -d "$PWD/frontend.XXXXXX")
  tar -xzf ai-security-audit-frontend.tar.gz -C "$stage"
  cat "$stage/frontend-update/frontend/revision.txt"
  bash "$stage/frontend-update/install.sh" "$PWD"
  ./manage.sh ps frontend
)
```

安装脚本自动检查文件、锁和挂载路径，将原前端备份至 `.application-backups/frontend-<时间>-<PID>/frontend`，只重建 frontend 服务。服务启动失败时会尝试恢复旧版。网页会短暂中断，后端、数据库和 Worker 继续运行。恢复后用 Ctrl+F5 强制刷新。如果启用了访问令牌，需要重新登录。

## 使用

- 概览卡片可进入对应状态的任务。趋势按浏览器本地日期统计最近 100 个任务，超出范围的日期留空，最早一天可能只有部分记录。总数和状态分布采用当前账号有权访问的全部任务。
- Ctrl 或 ⌘ 加 K 可搜索项目名或任务 ID。侧栏支持折叠，浅色和深色模式可切换。
- 新建扫描可选择或拖入一个非空 ZIP，最大 32 MiB。真实模型和模拟运行分开标记。开启对话留存可能记录代码和模型响应，需遵守项目的数据管理要求。
- 任务页分别展示子任务、阶段文档及校验进度。打开阶段产物可按章节阅读。执行动态中可展开完整事件。
- 审核与报告按完成情况分组。选中候选后可查看证据和修复建议。有权限的用户可以填写审核依据并提交。导出人工确认结果时只包含已确认的记录。
- 侧栏中的历史规则扫描独立保留，仅有权限的账号可见。

## 本地开发与前端回归

在源码仓库根目录，使用 Node.js 24 与 npm。开发服务器将 /api 代理到 127.0.0.1 的 8000 端口。

```bash
cd frontend
npm ci
npm run build
npm run dev
```

浏览器测试从仓库根目录运行。使用已有的 Playwright 和 Chromium，必要时用环境变量 PLAYWRIGHT_MODULE 与 CHROMIUM_PATH 指定路径。测试连接模拟接口，不会提交真实任务。

```bash
node frontend/scripts/test-workspace.mjs
node scripts/test-model-trace-ui.mjs
```
