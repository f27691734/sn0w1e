# CodeAgent Web 架构

适用版本 `review-3`，详见[安全规范](review-policy.md)。见[问题复核契约与验收](issue-review.md)。这里描述新建页面的「自动规划」。历史三阶段运行时见 [Security Agent 归档](security-agent/README.md)，测试结果见[交接记录](project-status.md)。

## 请求如何走完一轮

```mermaid
flowchart LR
    UI["Vue 上传与审核"] --> API["FastAPI · code-review"]
    API --> ZIP["ZIP 快照"]
    API <--> DB[("PostgreSQL")]
    Worker["review-worker"] <--> DB
    Worker -->|只读| ZIP
    Worker -->|内部 HTTP| Bridge["codeagent 容器"]
    Bridge -->|stdin| CLI["CodeAgent CLI"]
    CLI -->|stream-json| Bridge
    CLI --> Model["企业模型服务"]
    API --> Export["在线报告与 JSON"]
```

页面 [NewScan.vue](../frontend/src/pages/NewScan.vue) 调用 `POST /api/v1/code-review/uploads`。[upload](../backend/app/code_review/api.py) 校验授权、保存快照并返回 HTTP 202。默认 `project` 自动生成范围。`targeted` 才会停在 `awaiting_scope` 等待手动提交。`simulation` 不调用模型，也不能生成可人工确认的真实发现。

[review-worker](../compose.yaml) 运行 `python -m app.code_review.workflow`。它轮询 PostgreSQL，按项目认领一次状态推进。模型调用不占用上传请求或数据库行锁。Redis 和 scanner-worker 仍可能随 Compose 启动，项目审阅无需向它们提交扫描任务。`AUDIT_LEGACY_EXECUTION` 默认关闭旧扫描及三阶段新执行请求，历史数据、迁移与部分公共实现仍保留。

## 阶段与数据边界

[run_project_unit](../backend/app/code_review/project.py) 定义 8 个阶段。[阶段提示词](../backend/app/code_review/prompts/) 与 [Pydantic 契约](../backend/app/code_review/contracts.py) 配合使用。项目模式调用画像、边界、计划、初审和问题复核五种提示词。分段、汇总与最终报表由程序完成。

| 阶段 | 当前行为 | 数据与限制 |
| --- | --- | --- |
| `profile` 项目画像 | 先登记文件、分组和排除原因，再交给模型概括 | 提供数量、语言、构建文件名等元数据，未读业务函数体。目录分组不等于真实组件 |
| `boundaries` 信任边界 | 依据画像、清单统计和选填架构说明形成假设和未知项 | 不保证识别全部框架、接口或权限关系 |
| `plan` 审阅计划 | 每批最多 16 个模块，组合基础条款和选定条款族 | 结构校验持续失败时可回落到基础条款，并记录专项缺口 |
| `prepare` 生成工作项 | 读取合格文件、复核哈希并按行切分 | 每项最多 120 行，按序列化估算约 16,000 字节，文件数和工作项数分开统计 |
| `assess` 初审 | 给定当前片段、有限辅助材料、画像和选定条款 | 校验条款集合及引用归属。记录限制和证据，不能推定运行影响 |
| `challenge` 问题复核 | [仅取已提出的问题和引用行](../backend/app/code_review/second_opinion.py)，同模块合批 | 初审出队后开始。无问题不调用。[逐条验证回执](../backend/app/code_review/receipts.py)和置信度 |
| `reflection` 结果汇总 | 程序统计已入账的每条意见 | 区分证据判断和技术失败，不调用模型 |
| `report` 报告 | 生成审阅摘要和规范覆盖统计 | 进入 `completed` 或 `partial`。授权用户可查看、追加审核记录并导出 JSON |

**知识加载。** [policy.load](../backend/app/code_review/policy.py) 合并 [SKILL.md](../backend/sn0w1e_runtime/skills/secure-code-review/SKILL.md) 的 65 条通用条款和 [10 条安全规范](../backend/app/code_review/policies/security.md)。模块计划包含 4 条基础约定、10 条强制规范和模型选中的条款族。按工作项语言补充的条款与计划去重，报告按同一集合计数。语言说明和条款参考按需加载，实际请求的资源摘要可在报告中核对。

**证据。** review-3 的 `peer_evidence` 最多选择两个明确关联的模块，每个模块仅在合资格文件唯一时提供辅助材料，限开头 32 行及约 1,800 字节。复核只看到初审记录的主张、要求、依据、限制和已引用行，不发送初审判定标签、建议和人工决定。当前路径没有全仓调用图、完整 Git 历史分析或任意文件访问能力。

## 运行时与故障处理

- [archive.py](../backend/app/code_review/archive.py) 限制 ZIP 内容与路径，[project.py](../backend/app/code_review/project.py) 复核文件快照。上传最大 32 MiB，解包内容最大 1 GiB，最多 100,000 个条目（含目录），单文件最大 2 MiB。支持指定扩展名的 UTF-8 Java、XML、Python、C/C++、Go 文件。未支持、空文件、受阻和模拟结果分别计数。
- [workflow.claim_unit / run_once](../backend/app/code_review/workflow.py) 使用项目租约和认领标识。在同一事务提交有效回执与检查点，取消或换主后的旧回执不能写回。租约过期进入 `interrupted`。恢复接口接受 `failed`、`interrupted`、`cancelled`。`partial` 属于可读终态，可对可恢复的技术异常单项或批量重试。
- [CodeAgent.stage](../backend/app/code_review/gateway.py) 组装阶段提示、Schema 和材料。首次调用新会话，格式或引用校验失败时在原会话纠正一次。技能和提示词摘要用于检查恢复时的版本一致性。回执数只在成功提交步骤后累加，不代表 CLI 尝试总数或模型请求数。
- [web_bridge.py](../backend/sn0w1e_runtime/web_bridge.py) 在内部端口 8091 接收请求。单实例忙时返回 503。单次调用上限 600 秒，480 秒无有效进展可报 `no_progress`。登录卷可用空间低于 1 GiB 时触发保护。见 [进程控制](../backend/sn0w1e_runtime/process.py) 和 [事件解析](../backend/sn0w1e_runtime/protocol.py)。
- [probe.exchange](../backend/sn0w1e_runtime/probe.py) 以非 root 身份启动外部 CLI，禁用工具，通过标准输入提交材料，接收结构化事件。未显式指定模型及推理强度。单人测试离线包由网关自动提供非管理身份。浏览器不持有令牌。CodeAgent 登录和服务间密钥独立保留。不要把凭据或报告提交到 Git。

## 持久化与人工审核

[0018](../backend/alembic/versions/0018_code_review.py) 与 [0019](../backend/alembic/versions/0019_project_code_review.py) 定义增量迁移。[数据模型](../backend/app/code_review/models.py) 分离作业、模块、文件、片段、结论和人工记录。

| 对象 | 说明 |
| --- | --- |
| `code_review_jobs` | 任务归属、快照摘要、阶段、状态、租约和检查点 |
| `code_review_modules` / `code_review_files` | 分组计划、资产状态、字节数、原因与摘要 |
| `code_review_units` | 起止行、初审、复核和缺口 |
| `code_review_findings` | 初审问题、引用、复核意见、置信度与恢复状态 |
| `code_review_calls` | 按尝试记录耗时和批量信息，见[迁移 0020](../backend/alembic/versions/0020_review_diagnostics.py) |
| `code_review_decisions` | 追加式人工裁决历史与可选 CVSS 3.1 基础评分 |

[详情页](../frontend/src/pages/CodeReviewJob.vue) 轮询任务与覆盖。初审提交后即可查看问题，终态后可人工审核。后端 [decide](../backend/app/code_review/api.py) 检查权限、任务归属和结论类型。仅真实任务的 `deviation` / `uncertain` 支持人工处理。`confirmed` 可附向量，经 [计算器](../backend/app/security_agent/phase3/cvss.py) 计算评分。`false_positive`、`needs_info`、`pending` 分别表示误报、补证、重新打开。`export_report` 流式导出 JSON，含计划、工作项、结论和历史。旧平台的其他导出格式没有自动接入这条链路。
