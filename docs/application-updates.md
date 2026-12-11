## 信息收集失败恢复与来源引用修正

本次累计应用更新包含模型对话查看器、Phase 1 失败子任务面板及来源引用的有界修正。

验证：21 项引用/输出/接口回归、34 项阶段与恢复回归通过（含重复用例），补充两项来源修正边界测试通过。Chromium 验证对话折叠、分页、角色分区及失败任务重试入口；引用连续错误仍会失败，不视为已通过。

当一个子任务失败时，阶段门禁仍暂停后续阶段；页面显示具体错误、字段诊断与“重试该子任务”，保留成功任务及预算，不再显示会触发 recon_manual_intervention_required 的普通继续按钮。

recon_source_not_disclosed 表示模型引用了当前任务未完整读取的来源，属于证据校验拒绝。新版本在原会话中反馈实际可引用来源并允许最多两次修正；每次重新执行证据校验，仍不合格则保留失败。不自动把未知引用映射为合法证据，不跳过失败任务。

已有失败记录安装后不会自动重跑。打开原任务页，点击“重试该子任务”；任务通过后继续原阶段汇总，完整审计范围下自动衔接后续阶段。适用此前安装的 Phase 1–3 离线版本；无新增运行依赖、无数据库迁移，.env、data 和历史任务保留。

**本次含后端恢复逻辑，应安装累计 application 包，使用下方安装命令。** frontend 专用包仅更新显示，适合扫描仍在运行时使用，不包含来源修正和失败筛选接口。

## 模型对话可读性更新

模型对话新增请求/响应/工具分区、独立展开收起、整体关闭、收起全部及分页。扫描运行时优先使用本 Release 的 frontend 专用包，步骤见 docs/frontend-updates.md；它只重建网页服务。下方 JSON 兼容修复包含在累计 application 包中。

## JSON 代码块兼容热修（2026-12-11）

适用于 Phase 1–3 完整离线版本。修复模型返回完整 Markdown JSON 代码块时被误判为 recon_task_output_invalid 的问题；原 Schema、任务身份、证据权限和阶段门禁继续执行。信息收集任务新增 validation_errors 字段及公开失败事件诊断，只保存字段路径/错误类型，不额外保存原始业务响应。

下载本 Release 的 ai-security-audit-application.tar.gz 和同名 .sha256，放到项目根目录，以 root 执行：

```bash
cd /data_disk/w00918904/sn0w1e
sha256sum -c ai-security-audit-application.tar.gz.sha256
mkdir -p json-fence-hotfix
tar -xzf ai-security-audit-application.tar.gz -C json-fence-hotfix
bash json-fence-hotfix/application-update/install.sh /data_disk/w00918904/sn0w1e
./manage.sh ps
```

回归验证：61 项阶段/协议/证据测试通过，另有带代码块的外部任务身份拒绝测试通过；覆盖完整三阶段的 native 与 json_actions 路径、无效 JSON/额外说明/未知字段拒绝及字段诊断持久化。协议夹具不代表内部模型语义质量。

这是应用更新，保留 .env、data、任务和对话历史，无新增运行依赖或数据库迁移。安装器备份旧应用并重新创建相关服务。安装后通过 POST /api/v1/security-agent/operations/<operation-id>/phase-1/tasks/<failed-task-id>/retry 重试一个失败子任务验证；普通“继续”不负责重置已失败子任务。其余失败子任务可在 Operation 再次暂停后逐一重试。若后续仍校验失败，通过 phase-1/tasks API 的 validation_errors 查看具体字段。本修复只确认解决 JSON 包装问题，不保证模型内容不存在其他 Schema 或语义问题。

# 应用和运行镜像更新

当前版本只有一个 AI 引擎 Security Agent，完成到 Phase 3。源码清理移除了旧 V1/V2、动态验证和旧部署覆盖文件。

应用包用于**当前运行布局**的后续更新：替换整个 application 目录，备份旧目录，再重建 backend、agent-worker、scanner-worker、frontend。不会仅复制新文件导致旧模块残留；不会操作 PostgreSQL/Redis 数据或其他 Compose 项目。

```bash
bash application-update/install.sh /data_disk/w00918904/sn0w1e
```

安装器校验 SHA256、运行依赖、Git 可用性和当前 Worker 布局。发现旧 agent-v2/verification 覆盖文件或旧基础服务时，在停止任何容器前拒绝安装；旧 V1/V2 需要新完整包，不强行兼容。旧源码备份仅留在部署备份目录，不作为运行入口。

依赖变化时先导入匹配的新运行镜像。联网打包使用 scripts/package-application.sh、scripts/package-runtime.sh 或 scripts/package-offline.sh；最终离线包需要 Python、Git、PyYAML、LangGraph、Tree-sitter、Semgrep、PDF 字体等全部运行依赖。

本轮没有发布部署包或操作用户环境。真实内部模型语义尚待内网验收。Phase 3 说明与 A–E 内网测试步骤见 SECURITY-AGENT/phase-3.md；数据库增量升级到 0017，只增加 WorkItem.audit_state，不增加占位表或运行依赖。旧 Phase 2 运行镜像若已包含现有依赖可使用应用包更新；未完成本批验收前不要覆盖用户部署。
