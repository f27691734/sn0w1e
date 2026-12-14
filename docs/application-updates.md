## Markdown 章节追加修复

本次累计应用包包含新版前端和后端文档写入修复。上一段没有换行、下一段直接以 Markdown 二级标题开头时，写入器会自动分行。普通分片仍按原文续写。文档内容、来源和版本校验保持不变。请按下方步骤安装应用包并新建任务，已暂停的旧文档不会被改写。

## Phase 3 累计更新 · 信息收集文档校验与修复

已使用 Phase 3 离线运行环境的用户只需安装本次 `ai-security-audit-application.tar.gz`。已包含 `e80a344434e1` 及此前的修复，可以跳过中间版本。仅更新前端不会安装后端修复。本次没有新增运行时依赖、数据库迁移或模型配置项。

- 新建扫描时，信息收集主会话按契约写入英文二级标题和完整的 Markdown 来源链接。
- 如果项目画像文档仅缺 `## Facts`，程序会尝试使用已保存的结构化事实和已交付的来源生成新修订，再校验全部文档。内容不完整或来源无法核实时，仍保留校验错误并交给模型修复。
- 待修文档按修复轮次、修订版本和分页参数统计重复读取。同一轮次对同一版本同一页的读取仍有次数限制。已通过的文档保持只读。
- 任务页显示缺失标题和重复调用受阻的原因。升级后请新建任务测试，不会自动重试或改写旧任务。

- 主会话收到单行说明和提交 JSON 时，按草稿、任务身份和阶段清单严格核对。草稿仍需通过文档校验。
- 两种工具协议每条响应最多接收 16 个工具请求。每个会话对超限批次或提交 JSON 语法错误共用一次格式纠正机会，保留原预算。
- 任务页区分最新失败原因、上下文预算及历史事件。模型传输、存储、数据库和 Worker 超时有独立诊断。

在原部署目录中保留 `.env` 和 `data`，先暂停活动任务并等待检查点，保持原服务运行。将本次应用包放在该目录，执行以下命令。安装器会校验包内文件、核对容器归属、备份原应用，再重建应用服务。

```bash
(
  set -eu
  cd /data_disk/w00918904/sn0w1e
  stage=$(mktemp -d "$PWD/update.XXXXXX")
  tar -xzf ai-security-audit-application.tar.gz -C "$stage"
  bash "$stage/application-update/install.sh" "$PWD"
  ./manage.sh ps
  cat application/revision.txt
)
```

安装完成后强制刷新页面，重新上传测试 ZIP，选择已配置的模型并启动新任务。信息收集通过的标志是项目画像已保存、五份文档全部通过校验并生成阶段清单。只看到子任务全部完成时，仍需等待汇总和校验。详见包内 `SECURITY-AGENT/runtime-recovery.md`。

以下为历史版本说明，安装一次即可。

## 任务工作台与访问控制

[安装、权限、审核与排障](security-agent/operations-console.md)。离线包见 `SECURITY-AGENT/operations-console.md`。本版本累计包含以下较早更新。

## Phase 3 主汇总恢复与流式进度

[查看故障对照、升级步骤和可选流式设置](security-agent/runtime-recovery.md)。离线包内请打开 `SECURITY-AGENT/runtime-recovery.md`。下文保留之前各批次的变更说明。

## 测试阶段长读取等待：600 秒

新增可选 `AUDIT_LLM_READ_TIMEOUT`，范围 1–600 秒，留空时沿用 `AUDIT_LLM_TIMEOUT`。测试阶段建议 600 秒。原 TIMEOUT 仍限定 1–60 秒，控制连接、写入和连接池等待；恢复现有任务时保持它的原值。新读取设置不改变模型、协议、输出预算、模型身份哈希或 Checkpoint，因此已有失败任务可保留子任务恢复。

读取等待大于 60 秒时，每次模型调用只发送一次请求，不叠加同次调用的自动网络重试。Worker 时限同步按配置计算：soft = 3 × (读取等待 + 2 × 原 TIMEOUT) + 120 秒，hard = soft + 15 秒；领取工作时有效租约至少 hard + 30 秒。这里为有界的原始调用和最多两次来源修正留出时间，仍保留整体执行上限。短读取模式沿用原 210/225 秒时限和原租约。HTTP 读取超时是相邻网络读取的等待上限，不是请求总耗时保证。

以 READ_TIMEOUT=600、原 TIMEOUT=60 为例，soft=2280、hard=2295、有效租约至少2325秒。原 TIMEOUT=30 时分别为2100、2115、2145秒。不会改写原 Operation 的 policy、累计调用次数或累计执行时间。升级前排队的旧短时限消息会在领取工作前重新投递为新时限，防止旧消息仍在210秒处中断。

在原部署根目录 `.env` 中新增或修改这一项，保留原有 `AUDIT_LLM_TIMEOUT`、模型地址和输出配置：

```dotenv
AUDIT_LLM_READ_TIMEOUT=600
```

安装本 Release 的累计 application 包（包含 Compose 透传及 Worker/租约适配），按下面流程安装。安装器重建相关 API/Worker，保留数据和子任务；不需要导入新镜像或执行数据库迁移。安装后核对实际加载值和 Worker 时限，不输出密钥：

```bash
./manage.sh exec -T agent-worker python -c 'from app.llm.config import settings; from app.security_agent.worker import core_step; s=settings(); print("timeout=", s.timeout, "read_timeout=", s.read_timeout); print("worker_soft=", core_step.soft_time_limit, "worker_hard=", core_step.time_limit)'
```

强制刷新原任务页，点击“重试主汇总调用（保留子任务）”。仅当原剩余预算允许时可恢复。新失败诊断包含 `read_timeout_seconds`、`elapsed_seconds` 和自动重试次数；长等待下 attempt=1 是有意限制。ReadTimeout 表示客户端等待响应数据超时，不能单独证明模型服务宕机。若600秒仍超时，需要检查内网模型服务的排队、生成时延和代理设置。

长等待会更久占用 Worker 槽位，Worker 异常退出后的租约自动接管等待也相应变长。取消任务会阻止后续结果提交，已经发出的请求可能继续等待到返回或超时。

验证：54 项后端测试通过，Compose 空值/600 秒透传与实际注册的 Celery 时限检查通过。覆盖模型传输、旧模型身份兼容、只改读取等待、HTTPX 超时透传、非法值拒绝、长等待只发一次、旧短等待有界重试、ReadTimeout 后保留主汇总检查点/子任务恢复，以及长租约防重复领取、过期重新接管、旧持有者无法发布、旧队列时限重新投递。没有调用真实内网模型。

## 主汇总模型调用恢复（11/11 子任务通过后）

信息收集子任务完成不等于阶段完成：主会话还需要汇总 Project Profile、生成五份产物并通过 Manifest 校验，之后才进入威胁面分析。

新增“重试主汇总调用（保留子任务）”入口及 POST /api/v1/security-agent/operations/<id>/retry-synthesis。只允许 Phase 1 全部子任务成功、主调用以 model_request_failed 失败、原预算尚有余额且产物未锁定时恢复。保留原 Session、Checkpoint、子任务、已有产物及累计预算；重复点击、取消/已完成任务、子任务失败、预算耗尽均不允许走该入口。配置身份变更需先恢复原模型配置，API Key 更新不属于模型身份变更。

模型调用失败新增独立公共诊断：HTTP 状态、响应是否完整、结束原因、工具调用数量、正文长度、固定类型的异常或字段诊断；不保存响应正文或密钥到公共事件。即使原始对话达到容量限制仍可查看新的失败摘要。旧失败没有这些新摘要时，重试后若再失败才会生成。未知网络错误不伪装为已查明根因。

本包为累计应用更新，沿用下面的安装流程；不需要清理数据或重扫已完成子任务。安装后强制刷新页面，在原任务点新按钮。该按钮只恢复失败调用，并不保证上游模型服务已恢复；若再失败，请提供“最近模型调用诊断”。

验证：27 项阶段、引用、接口与依赖边界回归通过；新增恢复/诊断测试通过。覆盖主调用 HTTP 503 失败→保留所有子任务和检查点→重试后完成 Phase 1，公共诊断不含远端正文；无剩余预算和重复重试被拒绝。前端构建与 Chromium 交互回归通过，包含主汇总重试入口以及子任务完成与阶段完成的区别。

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

发布的应用包供用户自行更新，未操作用户环境。真实内部模型语义尚待内网验收。Phase 3 说明与 A–E 内网测试步骤见 SECURITY-AGENT/phase-3.md；数据库增量升级到 0017，只增加 WorkItem.audit_state，不增加占位表或运行依赖。旧 Phase 2 运行镜像若已包含现有依赖可使用应用包更新；未完成本批验收前不要覆盖用户部署。
