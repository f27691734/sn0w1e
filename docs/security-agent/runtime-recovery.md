# Agent 运行与故障恢复

本文说明当前源码的恢复规则。已部署的旧版本可能没有以下提示和恢复选项。此次调整沿用原有三阶段工作流、证据校验和人工审核权限，无新增数据库迁移或运行时依赖。

## 先看任务页

子任务统计只覆盖分片处理。例如信息收集达到 11/11 后，主会话仍需保存项目画像、写入五份产物并校验清单。请同时查看项目画像保存状态、最近请求预算和执行事件。历史任务只能展示当时保存的记录。更新无法还原此前被截断的正文或补齐旧事件字段。

| 页面提示 | 含义与操作 |
| --- | --- |
| `recon_component_dependency_unverified` | 某个组件声明的依赖没有匹配元数据。工具会向模型指出组件、字段和数组下标。仍需按清单核对，程序不会将推断依赖自动转为已验证依赖。 |
| `truncated` | 查看 `execution_status` 和 `delivery_limit`。前者记录工具执行结果，后者区分单条结果过大和本轮剩余空间不足。截断不会授予新增证据，写操作先核对持久化状态。 |
| `model_context_budget_exhausted` | 客户端在发出模型请求前拒绝了超限上下文。新事件记录各项字节数及 `sent=false`。延长读取等待时间没有帮助。 |
| `model_request_failed` | 查看最近一次模型调用诊断。读取超时、HTTP 错误、流中断和响应异常需要分别处理。 |
| `artifact_section_missing` | 查看错误中的路径和章节名称。标题必须是独立的 Markdown 二级标题，如 `## Facts`。单独缺少该章节的项目画像可由结构化事实补写，事件 `profile_facts_rendered` 记录修订号，最终以 `artifact_manifest_validated` 为准。 |
| `artifact_reference_syntax_invalid` | 来源需要完整的 Markdown 链接，例如 `[说明](source://UUID)`。只能引用本次已交付的真实来源，裸地址无法通过校验。 |
| `repeated_tool_budget_exhausted` | 在 `tool_repeated` 事件查看工具名、次数与上限。待修文档的 `read_artifact` 按轮次、版本和分页参数计数。其他工具及会话总预算维持原限制。 |
| `stage_submission_invalid` | 检查提交清单的字段和错误类型。即使已写入 5/5 份草稿，也需要通过独立文档校验。页面如果显示“重试阶段提交”，可从已提交的检查点继续。 |
| `model_action_invalid` 或 `model_response_invalid` | 检查 JSON Actions 协议、接口格式和事件原因。HTTP 200 只说明收到了成功状态码。 |
| `tool_batch_limit` | 单条模型响应中的工具请求超过 16 个。该批不执行。这个上限与 Worker 并发数无关。 |
| `worker_soft_timeout` | Worker 单轮执行超过软时限。结合事件核对卡在模型请求、文件访问还是工具处理。 |
| `storage_capacity_exhausted` | 上传返回 HTTP 507。检查本项目上传与产物卷所在分区的空间、inode 和配额。不要清理其他项目的数据。 |
| `storage_not_writable` 或 `storage_io_failed` | 检查卷是否只读、服务用户权限及挂载状态。若执行失败事件含 `cleanup_pending=true`，有本次未提交文件清理失败，应先核对日志和现有数据。 |
| `database_operation_failed` | 检查 PostgreSQL 可用性。数据库持续不可用时，失败事件本身也可能无法保存，需同时查看 Worker 日志。 |
| 子任务失败并暂停 | 打开对应阶段的任务列表，定位失败项并单独重试。第二、三阶段可按失败状态筛选并分页。 |
| 所有子任务完成，主会话失败 | 仅在页面显示“重试主汇总调用（保留子任务）”时使用。提交后如果派发失败，请检查本项目 Redis 和 agent-worker。 |

主汇总重试适用于三个阶段符合条件的模型请求失败、动作或提交错误，以及仍有可压缩历史的旧超限检查点。要求同一模型配置、子任务已完成、没有产物阻塞且剩余时间和调用次数允许。恢复不会重置预算。新版本压缩后仍超限时，页面不再重复提供同一请求的重试按钮。此时请保留诊断，缩小单次输入或分包新建测试任务。该限制仍可能影响很大的项目画像或单轮输出。

## 校验与恢复的顺序

1. 普通 HTTP 和 SSE 都要求响应完整，检查结束原因与工具列表是否一致。只对配置允许的临时网络故障、限流及部分服务端错误自动重试。读取超时设置超过 60 秒时，关闭同一轮的传输重试。
2. 原生工具协议和 JSON Actions 共用每条响应的数量上限。工具执行前先检查整批调用预算、当前历史中的调用 ID 和重复参数。通过预检查后按顺序处理，各工具仍独立校验权限和参数。部分工具可能返回失败，检查每条结果的实际执行状态。
3. 三个阶段及子任务在 `core/structured_output.py` 统一校验提交内容。拒绝重复键、非有限数、身份冲突等歧义。原生协议主汇总提交有一行状态说明和空行时，只有在草稿齐全、身份和清单完全匹配、未处于文档修复阶段等条件下，才能去掉说明。文档、引用和证据校验继续执行。
4. 对提交 JSON 语法错误或工具批次过大，每个会话共用一次自动格式纠正机会。记录 `format_correction_scheduled` 后先保存检查点，下轮按原预算重新请求。纠正不自动接受任何结果。已有引用修正和文档修复分别按自身上限运行。手动重试沿用已有数据与剩余预算。
5. 检查点只代表已提交的进度。暂停可继续，子任务阻塞需要按失败项处理，取消或失去租约的旧 Worker 不能提交新结果。遇到 `lease_expired` 时核对恢复次数。超过上限会明确记录 `work_recovery_exhausted`。

## 上下文与事件

- 参考 [Mantis 的节点预算管理](https://github.com/google/mantis/blob/7cace0a17d429414b977ca76057a9913b759ab47/reference/core/graph_loader.py#L2142) 和 [DeepAudit 的分阶段编排](https://github.com/lintsinghua/DeepAudit/blob/fdac4bd704b2589ca1555bf0733e4524020fd750/backend/app/services/audit_engine/agents/orchestrator.py#L1153)。实现沿用本项目的 Gateway、阶段状态、证据回执和检查点。
- `native` 和 `json_actions` 分别计算消息、工具定义和协议封装。界面单位为本地上下文预检的 JSON 字节，不等同于模型 token 或完整 HTTP 请求大小。
- 在工具回传和下一轮推理前尝试缩短早期重复可读的结果及过大的历史工具参数。保留当前轮、任务范围、工具配对、必要的回执和分页位置。只在需要时操作，不会无限扩大窗口。没有额外调用模型做摘要，也没有建立完整原文归档。
- 事件页默认展示最近 100 条中的重要事件，勾选可看全部调用和检查点。翻到历史页后自动暂停跟随。公开事件只输出状态及诊断指标，原始对话仍受单独开关和容量限制。开启记录前请评估代码和业务数据的保密要求。
- 最近一次请求预算和最近一次失败诊断分别查询。当前阶段清单失败时查看 `stage_submission_rejected`，更早的模型网络或协议故障仍可在历史事件查看。

## 离线更新

仅适用于已部署兼容 Phase 3 运行镜像的环境。将压缩包和同名校验文件放在本项目部署目录，先等待正在执行的任务结束。安装器会暂停并重建本项目的应用服务，在 `.application-backups` 留下备份。保留 `.env`、数据目录和现有镜像。若安装器提示运行时依赖不匹配，停止安装并核对基线，勿绕过校验。

```bash
cd /data_disk/w00918904/sn0w1e
(
  set -eu
  sha256sum -c ai-security-audit-application.tar.gz.sha256
  stage=$(mktemp -d "$PWD/update.XXXXXX")
  tar -xzf ai-security-audit-application.tar.gz -C "$stage"
  "$stage/application-update/install.sh" "$PWD"
  ./manage.sh ps
  cat application/revision.txt
)
```

## 可选的模型流式响应

如内网网关支持 OpenAI Chat Completions 的 SSE，在原部署目录的 `.env` 中设置下列选项。默认关闭，可在安装之前修改。保留已有模型、密钥及超时配置。

```dotenv
AUDIT_LLM_STREAM=true
```

如果安装以后才修改配置，只重建本项目的两个服务。

```bash
./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend agent-worker
./manage.sh exec -T agent-worker printenv AUDIT_LLM_STREAM
./manage.sh logs --no-color --tail=80 agent-worker
```

Worker 在首个有效分片和后续有数据时约每五秒记录一次计数。浏览器轮询展示进度。代理缓冲、网关长时间无数据或返回普通 JSON 时，页面可能看不到中间进度。该模式不会展示模型的私有推理过程。SSE 对话显示组装后的正文和工具请求。必须收到完整的结束标志及合法工具参数才允许执行。若同一请求返回普通 JSON，直接按原协议解析，不额外补发请求。网关拒绝流式请求时将开关改回 false 并按上面步骤重建。

## 验收范围

`backend/tests/security_agent/test_upload_runtime.py` 通过上传接口发送 100 个简单 Java 文件，使用模拟模型和默认 128000 字节预算，断言三阶段完成、文件和字节覆盖一致、工具回传未截断。`test_context_recovery.py` 覆盖历史检查点恢复、主汇总、工具交付和事件翻页。`test_stream_transport.py` 用模拟 HTTP 分片验证断流与进度可见性。以上结果不能证明真实内网模型的响应兼容性、分析质量或原任务必然成功。

`test_protocol_reliability.py` 覆盖普通响应、流式响应、两套工具协议、格式纠正中断恢复、预算和敏感信息隔离。`test_storage_failure.py` 注入磁盘满、只读、权限、部分清理失败和 Worker 超时。涉及真实 PostgreSQL、Redis 和 Celery 的队列用例须在隔离测试环境运行。
