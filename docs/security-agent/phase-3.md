# Phase 3：全量基础审计与主动漏洞识别

本批按 `full-rewrite-specification.md` 的 Phase 3 实施。入口是 AI 审计，静态扫描仅为可关闭的辅助输入。只产出供人工复核的安全候选，不执行 Challenge Review、False Positive Reflection、最终报告、PoC、动态验证或自动利用。

## 调用关系

```mermaid
flowchart TD
    Upload[新上传 full_audit] --> P1[Phase 1 受限元数据 + LLM]
    P1 --> M1[五份产物 / Project Profile / Manifest]
    M1 --> P2[Phase 2 LLM 威胁面分析]
    P2 --> M2[共享版本化威胁模型 / 五份产物 / Manifest]
    M2 --> Gateway[CodeGateway 校验快照 / 文件 / 结构索引]
    Gateway --> Input[冻结 AuditInput / 程序调查种子]
    Input --> Planner[独立主会话 LLM 风险计划]
    Planner --> Ledger[所有支持文件的基础任务]
    Planner --> Deep[五种策略专业深度任务]
    Ledger --> Loop[独立 LangGraph 模型与工具多轮循环]
    Deep --> Loop
    Loop --> Evidence[程序 EvidenceStore / 代码重读校验]
    Evidence --> Candidates[CandidateRecord / Python CVSS 3.1]
    Loop --> Results[任务结果 / Coverage Ledger]
    Results --> Synthesis[同主会话结构化续接 / 汇总]
    Candidates --> Synthesis
    Synthesis --> Bundle[不可变调查包 / 五份 Markdown / Manifest]
```

实际入口为 `core/orchestrator.step`、`phase2/transition.advance_pipeline` 和 `phase3/execution.turn`。`phase3/transition.begin_phase_three` 只在前两阶段产物与结构化状态合格后创建新的阶段会话，不携带前两阶段对话。`CodeGateway.collect` 通过经过审查的底层 AST Parser、ContextBuilder、SourceReader 和 Semgrep Adapter 复用基础能力，不调用旧 Agent。

## 文件覆盖与计划

`phase3/workspace.AuditWorkspace.prepare` 为冻结资产清单内每个支持文件生成不超过 6000 UTF-8 字节的基础审阅区间，空文件也有记录。vendor、generated、tests 没有目录免检。每个区间必须完整交付源码，加载实际角色资源，读完共享项目上下文，查询辅助规则结果，并提交 15 类结构化安全检查。代码被读取不等于审阅成功；截断结果不新增可引用证据和覆盖字节。

`AuditWorkspace.coverage` 根据持久化任务生成文件台账：真实审阅字节、完整审阅文件、基础/深度状态、失败、未知项、已尝试方法、不支持特征和重试状态。最终完整台账写入不可变调查包和程序维护的 Markdown，不额外创建重复覆盖表。CoverageGap 另外记录 gap_id、target、gap_type、reason、impact、retryable、resolution_status；工具失败/截断保留为 observed 历史，不能自动等同于仍未审阅的代码。主会话可分页调用 get_coverage_gaps，人工可使用 gaps API。模拟执行同样执行真实文件读取，但所有语义检查明确为模拟/未知，覆盖不能解释为真实模型质量通过。

LLM 必须看完种子并提交 `PlanBatch`。`finalize_plan` 要求每个种子都有安排，高风险种子优先级不允许降低或降为仅基础审计。低风险可以保留有理由的 `baseline_only`，其基础任务始终保留；每种实际存在的调查策略至少安排一个深度任务。基础审计还能根据实际代码动态新增专业深度调查任务。

五种策略不是五个互相聊天的 Agent：

|策略|独立任务的输入来源|
|---|---|
|Attack Surface Driven|Phase 2 接口及共享威胁模型；只有真实唯一绑定才得到代码符号。|
|Sink Driven|真实 AST 危险操作；无需静态扫描发现。|
|Business Logic Driven|组件及其实际代码；即使没有静态候选仍可启动。|
|Rule Driven|辅助扫描器的真实归一化结果；关闭后不捏造规则候选。|
|Historical Risk Driven|当前快照中能匹配的 Git 变更/热点与本地历史元数据；无 Git 时明确缺失。|

## 专业调查与工具

`StageExecutor` 使用新的 LangGraph 模型→工具→模型循环，原生 Function Calling 与 JSON actions 均走同一 Python 白名单。`ScopedLoader` 只开放被选择的 identification 角色及允许资源。专业子任务隔离对话，任务间只共享冻结项目/威胁模型、结构索引和经验证的证据，不共享其他角色对话。

深度任务要求至少三次模型调用、两条有实际新增工具读取间隔的调查步骤，并查询 callers、callees 和控制线索。记录假设、所需证据、解释和下一个问题，不能把一次源码读取包装成完整调查。模型根据真实工具结果自行扩展，框架不强制其声称路径完整。

|工具组|实际能力与边界|
|---|---|
|list_files / read_file / read_file_window / search_code|只读冻结文件 UUID；文字搜索和 UTF-8 窗口有界，不接受任意宿主机路径。|
|search_symbols / get_function_source|真实函数、类、模块索引及其源码范围；大函数按 next_offset 继续。|
|get_callers / get_callees / get_symbol_references|双向跨文件关系、真实调用位置及参数表达式映射；保留 unresolved。|
|get_dataflow|底层 Context Engine 的近似流与路径关系，明确 precision=approximate。|
|get_entry_points / get_project_context|共享声明入口、实际绑定、威胁模型、组件和相关历史元数据。|
|find_security_controls|真实窗口及控制关键词线索，不把匹配关键字认定为控制有效。|
|get_static_scan_results|固定可信规则的真实结果及执行状态，不自动等同于漏洞。|
|register_evidence / verify_evidence|只把已交付代码缩小为真实证据并重读校验，不能由模型提交位置和代码。|
|record_investigation_step / create_finding_candidate|有来源的调查步骤及候选；不写人工审核状态。|
|get_audit_task_results / get_audit_task_detail|主会话分页看任务摘要，按需获取完整结构化调查细节，不共享子任务对话。|

动态分派、反射、异步消息、IPC 和无法解析的多路径不由同名函数猜测补齐。控制有效性必须关联实际输入、条件、下游作用范围和证据；有效结论要求至少两份证据且没有未解决控制问题。这只是证据与结构门禁，不能替代真实模型语义判断。

## 证据与候选

`phase3/evidence.EvidenceStore.issue/get` 从已校验 ZIP 经 SourceReader 读取字节，程序确定快照、文件哈希、位置、代码及关系载荷。证据 ID、内容哈希、相关位置和原始内容在使用时校验；未完整交付、别的 Operation、被篡改或模型虚构的证据被拒绝。

代码、调用、近似数据流、配置、接口声明和控制窗口是代码证据；Git/项目元数据沿用独立的 MetadataEvidence 契约，只能作为背景依据，不能充当主漏洞代码或路径证明。`EvidenceClaim` 区分支持、反驳、背景关联。主位置必须是真实非空代码。

`phase3/findings.construct` 接受中文标题、简短总结、影响、根因、修复、安全替代、入口/路径/校验/控制与未知项。路径必须由真实连续调用边构成。程序拒绝显式“不是安全问题/无安全影响”候选；缺乏入口、来源、完整路径或控制证据的高置信结论降为待核实，未证明入口的结果降为安全弱点。即使模型提出 confirmed，程序也不代替人工最终确认。

CVSS 使用 **3.1 Base Score**。模型提供八项指标及逐项中文理由，`phase3/cvss.calculate` 用 Decimal 和 FIRST 公式计算向量、分数和严重度；缺少指标保留未评分，不能随意指定分数。没有相应入口证据时不接受网络攻击向量评分。严重度、置信度、候选分类分开保存。

本阶段候选保存于独立 AuditState/调查包，`publication_status=candidate`、`review_required=true`。没有创建假的 ScanJob，也没有直接写现有 Finding/FindingReview。现有人工审核业务保留；候选正式发布、挑战复核、误报反思与最终双报告不在本批实现。

## 恢复、失败和产物

`WorkItem.audit_state` 由 **0017** 增量添加，沿用五张实际使用的表，没有新建占位表。已有 Phase 1/2 及业务数据不变，有审计数据时拒绝破坏性降级。

每次数据库租约步骤保存独立任务 Checkpoint、当前主会话、证据和工具交付记录，代次 fencing 阻止取消/过期 Worker 提交。任务输出失败或局部迭代/上下文/重复调用预算耗尽只失败该任务，其他任务继续。全局模型次数、活动时间和总证据容量耗尽则暂停 Operation，不自动无限重试。

Phase 2 接口评估结束后同样归档并结构化续接，避免上游全量台账长期挤占汇总上下文。完成调查后，原主会话全文归档为不可变 audit-context，使用同 Session 的结构化续接通知重新读取任务摘要；累计预算、读取证明、会话身份保持，不伪称仍记得旧全文。子任务会话从不拼接进主会话。

有失败时暂停为 audit_tasks_incomplete。用户可重试明确失败任务，或明确选择带缺口收尾；保留所有成功结果、累计预算和失败原因。后者状态为 phase_3_completed_with_gaps，不等同于全覆盖通过。操作内当前串行调度；Worker 并发支持多个 Operation，并非已实现单项目并行调查。

五份实际产物：coverage-ledger.md、audit-plan.md、investigation-index.md、finding-records.md、investigation-summary.md。覆盖和候选清单由程序分页写入，正文由主会话生成。全部通过来源、章节、完整清单、最新台账修订和 Manifest 门禁后才完成。

## API 与界面

上传默认 `execution_scope=full_audit`，可显式选 information_collection 或 threat_surface。可关闭 auxiliary_static；不影响文件基础审计或主动调查。真实模型配置沿用原 OpenAI Adapter；execution_mode=simulation 的结果始终标记模拟。

```
POST /api/v1/security-agent/operations/{id}/phase-3
GET  /api/v1/security-agent/operations/{id}/phase-3
GET  /api/v1/security-agent/operations/{id}/phase-3/coverage
GET  /api/v1/security-agent/operations/{id}/phase-3/gaps
GET  /api/v1/security-agent/operations/{id}/phase-3/tasks
GET  /api/v1/security-agent/operations/{id}/phase-3/candidates
GET  /api/v1/security-agent/operations/{id}/phase-3/candidates/{candidate_id}
GET  /api/v1/security-agent/operations/{id}/phase-3/evidence/{evidence_id}
POST /api/v1/security-agent/operations/{id}/phase-3/tasks/{task_id}/retry
POST /api/v1/security-agent/operations/{id}/phase-3/finalize-with-gaps
```

手动进入第三阶段适用于已完成的旧 threat_surface Operation；新上传自动衔接。分页 limit 有上限，所有敏感详情 no-store。界面展示三阶段进展、文件/字节覆盖、调查任务数、失败重试和带缺口收尾，候选按中文标题和总结列出，详情展示真实代码和可折叠结构数据。产物默认读各文件最新修订。

## 内网真实模型验收

本 Cloud 没有内部模型凭据，未完成真实内部模型质量验收。生产 Mock 不生成漏洞；测试目录内 A–E oracle 是固定响应生成器，只验证协议、证据和门禁，不可将其通过率作为漏洞检出率。

```bash
# 已安装 backend 依赖的 Python 环境；从仓库根目录执行。
export AUDIT_LLM_PROVIDER=openai
export AUDIT_LLM_BASE_URL=http://<内网地址>/v1
export AUDIT_LLM_MODEL=<模型名称>
read -rsp 'API key: ' AUDIT_LLM_API_KEY; export AUDIT_LLM_API_KEY; echo
export AUDIT_LLM_MAX_OUTPUT_TOKENS=8000
python scripts/test-security-agent-ae.py --output /data_disk/audit-ae-new
# 兼容服务不支持原生工具时，明确选择 --protocol json_actions。
```

脚本强制真实模型，A–E 每组使用新建临时 SQLite 和独立存储，不使用部署数据库，不执行夹具代码。验收真实 Controller→Service 证据、双向工具调用、参数化负例、类型检查有效性、不可达操作与无静态候选主动探索；保存私有目录下的任务、交互事件、所有产物和各项通过/失败回执。任何一项不满足返回非零，不能跳过后宣称通过。

真实项目联调可使用 `scripts/test-security-agent-model.py --scope full_audit --archive <项目.zip> --artifacts <新目录>`，它验证流程和产物，不替代 A–E 语义测试或人工复核。

## 已知限制与资源上限

- 支持 Python、Java、C、C++、Go 的现有解析能力；不提供语言完整语义证明。底层解析/上下文时间和节点限制会留下明确不完整状态。
- 单个代码文件最多 2 MiB；非 UTF-8、二进制、超限和解析失败记录原因。区间任务上限 4000、证据上限 5000 条/24 MiB，不通过隐藏跳过避免上限。
- Semgrep 使用现有可信规则和固定参数；不存在可复用的 CodeQL Adapter，本批明确返回 unsupported，不声称已执行 CodeQL。
- 默认上传预算为累计 4096 次模型尝试、每会话 128 轮、128000 序列化上下文字节，字节数不等于 Token。大型项目尤其是接口多、上游台账大的情况可能先在 Phase 2 汇总达到上下文上限，需要在创建 Operation 时显式调整 policy.context_bytes（最大 256000），不能把失败当安全。100 个简单 Java 文件的规模测试使用该显式较大预算，不代表默认预算覆盖任意百文件项目。
- 真正的模型语义准确率、复杂框架跨模块绑定、远程模型吞吐与长时间生产规模尚需内网实测。本批不部署、不提供虚构吞吐或安全保证。
