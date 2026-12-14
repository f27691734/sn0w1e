# Phase 3 实施计划

> 历史实施计划。原批次仅开发漏洞识别与候选管理，不涉及未来阶段或生产部署。当前任务范围与阶段衔接见[信息收集说明](phase-1.md)。

本批依据 Full Rewrite Specification V1.0 和 Phase 2 提交 `4806494`，沿用独立的 `security_agent`，不依赖已删除的 V1/V2。

## 代码审查结论

- core/StageExecutor、Orchestrator、模型 Adapter、Artifact Engine：保留多轮循环、会话、预算、fencing 和有限修复。
- context/ContextBuilder、Resolver、FlowAnalyzer、SourceReader 与 analysis/AstParser、run_semgrep：通过新 Gateway 复用；不得把声明类型解析或近似数据流提升为实际利用证明。
- analysis/index_repository 默认排除 vendor、依赖目录且语言表较窄，不能作为新全量覆盖入口。新 Gateway 以 Phase 1 全资产为准，复用底层解析器，不跳过低风险/第三方支持代码。
- 现有 Finding 必须依附 ScanJob，新入口没有静态扫描任务。因此本阶段持久化独立、待人工复核的 Finding 候选，不伪造静态任务或修改人工审核状态；最终业务发布不在本批范围。

## 实施顺序与文件

1. phase3/contracts、evidence 与 gateways/code_gateway：读取校验后的两阶段输入，冻结 AST/关系/静态结果，逐窗口注册真实代码证据，支持符号、双向关系、参数映射、近似流和安全控制线索。
2. phase3/workspace、execution、tools：覆盖台账、主 LLM 风险计划、独立基础审计/调查会话；攻击面、Sink、业务、规则、历史五类任务；低风险发现风险也升级；失败隔离、暂停恢复、精确重试。
3. phase3/findings、cvss：证据约束候选、代码位置程序填写、严重程度和置信度分离、CVSS 3.1 程序计算；无安全影响的结果不进入 Finding。
4. Artifact/API/Worker/最小前端接入：五份规定中文产物；程序台账/候选清单保护完整性，模型写分析文档；显式 Phase 2 任务可继续，选择 `full_audit` 的上传任务自动推进至 Phase 3。
5. 增量迁移 0017 仅新增实际使用的 WorkItem.audit_state；不新增空壳表，不破坏既有数据。
6. 独立五语言及四文件 Controller → Service 合成项目，A–E 正反用例；工具/证据越权、截断、全覆盖、参数化查询/校验/不可达调用、Checkpoint、PostgreSQL/Redis/Celery、迁移、前端和打包验证。

## 核心依赖

Operation → 阶段工作项 → Phase 3 Workspace/调度 → 独立 LangGraph 会话 → 新 Tools Gateway → 成熟解析/扫描/SourceReader。
所有任务共享冻结的 Project Profile/Threat Model；不共享调查对话。Evidence 只由程序根据快照内容和工具结果签发，候选只接受已实际交付且可再校验的 Evidence ID。

覆盖表示实际交付并经结构化审阅的字节，不表示无漏洞。解析、读取、静态工具及调查失败必须记录原因、尝试方法、未知特性和重试状态。预算耗尽不能伪装完成。动态分派、异步、IPC 或无法确定的传播记录 unresolved。

## 验收边界

每个支持代码文件完成基础审计，或明确记录失败；任务与代码区间不能无声丢失。无静态候选仍主动调查。所有候选有真实代码证据和调查记录，安全与非安全结论分离。五份文件通过契约，人工状态不被 AI 修改。
验收时记录测试结果和未验证项。Cloud 无法连接内部模型或缺少凭据时，明确标记协议夹具和模拟结果，并提供内网 A–E 真实模型验收命令。只有实际验证通过后，才能确认真实模型的漏洞发现质量达标。
