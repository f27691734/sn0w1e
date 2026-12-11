# 模型对话前端更新

本包仅适用于已安装新版 Phase 1–3 完整离线包、前端使用 application/frontend 挂载的部署。

- 请求：蓝色标记“平台 → 大模型”，按消息顺序展示系统、任务、历史模型与工具消息。
- 响应：绿色标记“大模型 → 平台”，展示 HTTP 状态、结束原因、响应正文及模型发出的工具调用。
- 工具结果：棕色独立标记，不当成模型响应。
- 每条记录、消息、正文和原始 JSON 均可反复展开/收起；支持收起全部、关闭面板和分页。
- 保留完整会话 ID、阶段、时间、模拟标记、原始记录及后端记录截断提示。

仅改善已保存轨迹的显示，不改变模型调用、记录开关、权限、容量限制或扫描流程。仓库/模型文本按普通文本显示，不执行 HTML。

## 安装

从 Release 下载 ai-security-audit-frontend.tar.gz 和同名 .sha256，放入 /data_disk/w00918904/sn0w1e，以 root 执行：

```bash
cd /data_disk/w00918904/sn0w1e
sha256sum -c ai-security-audit-frontend.tar.gz.sha256
mkdir trace-viewer-update
tar -xzf ai-security-audit-frontend.tar.gz -C trace-viewer-update
bash trace-viewer-update/frontend-update/install.sh /data_disk/w00918904/sn0w1e
```

安装只重建 frontend 服务；.env、数据库、上传、后端及 Worker 保持运行。网页会短暂不可用；服务恢复后强制刷新浏览器，重新打开任务页面。原前端保存于 .application-backups/frontend-<时间>-<PID>，安装失败会尝试恢复旧前端。

信息收集失败恢复面板需配套本次后端更新（失败筛选接口和有界引用修正）；针对 recon_source_not_disclosed 请使用同 Release 的累计 application 包。

本包不包含后端修复，已安装的 JSON 代码块热修继续保留。完整应用累计更新可使用同 Release 的 application 包，它会重建 API/Worker，适合扫描结束后安装。

## 验证

前端类型检查与生产构建、Chromium 桌面及390px窄屏回归通过。浏览器回归覆盖请求/响应/工具区分、历史 assistant 提示、独立与全部收起、两个面板关闭入口、分页、原始记录、HTTP错误、部分响应、模拟响应、空记录、接口错误、关闭后的迟到响应和 HTML 转义。

可在开发环境先构建 frontend，然后运行 scripts/test-model-trace-ui.mjs（需 Playwright；PLAYWRIGHT_MODULE、CHROMIUM_PATH 可指定现有工具路径）。测试仅使用固定接口夹具，不调用模型或写数据库。
