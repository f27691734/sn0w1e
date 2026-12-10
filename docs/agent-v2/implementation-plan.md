# V2 分阶段实施计划

## 已批准原则

V2 Orchestrator、State、Workflows、Tools Gateway、Evidence Store、Task Manager、Checkpoint 和 Finding Publication 全新实现；底层能力通过 Gateway 复用。V1 仅作历史和回退，不建设双向转换层。前端主体、基础业务与现有扫描算法保持独立。

资产全量登记、支持代码全量基础审计是硬约束；风险只影响顺序和深度。无静态候选仍主动调查。Recon 不读函数体与调用链。Git 为轻量子模块。Challenge 使用独立上下文；Reflection 默认开启但无人工裁决权限。证据由程序验证，CVSS 使用 3.1，不启用 PoC、动态验证或自动利用。

## R0 实施记录

1. 建立独立 V2 契约、冻结状态和校验转换。
2. 审查并封装 LLMAdapter、SourceReader、快照和文件摘要。
3. 实现程序证据登记与引用校验、结构化执行事件。
4. 实现独立三节点 LangGraph 模拟；清楚标记 simulation=true、analysis_performed=false。
5. 追加迁移 0008，仅创建运行、证据和事件三表。
6. 新增默认关闭的原生 API 和本地显式 CLI；V1 不改，R0 不接真实模型、生产队列或发布。
7. 测试结构校验、失败、篡改证据、跨运行引用、依赖边界、V1 隔离运行及增量迁移。
8. 完成全量回归和验收文档后停止。

## R1 实施记录

用户于 2026-12-10 确认本地未更新 R0，并批准继续 R1。本轮保留默认 V1，不生产部署，不进入 R2。

1. 新增受限 MetadataGateway，只枚举资产、读取白名单清单；不调用 SourceReader、AST、扫描或调用图。
2. 新增 Recon 工具白名单、独立 LangGraph 初始化流程与结构化执行记录。
3. 新增版本化 Project Profile、元数据证据、未知项；使用程序收集，不调用 LLM。
4. 新增管理员登记且绑定快照的 Git MetadataGateway，忽略原配置/hooks，不读取补丁或业务 blob。
5. 冻结全部可用本地 commit 对象，包含分支及悬空对象；按持久化清单分批处理，浅历史及失败不能当完整。
6. 追加 0009，新增实际使用的元数据证据、Profile、Git 历史和提交台账四表。
7. 新增原生 Recon API、Profile/证据/历史查询和本地 CLI；验证从 0007 或 0008 累计升级及 R0/V1 保留。

## R2 实施记录

用户于 2026-12-10 确认 R0、R1 均未在本地部署，并批准继续 R2。本轮不部署、不进入 R3。

1. 固定 Profile 版本，复核元数据证据；新增 ThreatModelInput/State/实体图与共享读取契约。
2. 新 Gateway 读取现有 CodeSymbol/CodeRelation 的安全标记和声明头；不重写 AST、不读取静态 Finding、不调用数据流求解器。
3. 复用 SourceReader、快照校验与 EvidenceStore，绑定程序确定的源代码位置。
4. 建立独立 LangGraph：读取并绑定索引 → 生成建模基线 → 验证模型证据。
5. 区分观察模式、攻击者/权限/边界假设和未知项；控制有效性与入口可达性保持未知。
6. 新增一张不可变 Threat Model 版本表，支持 parent 版本和精确版本共享，不按 latest 静默切换。
7. 增加原生 API/CLI、五语言测试、证据拒绝测试和 0007/0008/0009 累计迁移验证。

## R3 实施记录

用户于 2026-12-10 确认 R0–R2 均未本地部署并批准 R3。本轮不部署、不进入 R4。

1. 固定 R2 模型和 Profile，以原始资产清单建立全量 Coverage Ledger，不按风险排除文件。
2. 显式排除需理由；不支持、缺索引、编码、大小、读取失败等单独记录，不计完成。
3. 安全读取所有支持文件，按字节/行预算无损分块，支持 UTF-8 和超长行。
4. 新建独立基础审计 Gateway/Prompt/清单图，复用 OpenAI Adapter；结果检查清单、身份与证据引用。
5. 风险优先且每四次安排一次低风险名额。高风险、关注项或上下文不足仅标记深度调查需求。
6. 模拟不计真实审计；逐文件/区间/检查项持久化；预算不足、失败保留缺口。
7. 0011 增加 CoverageFile/AuditUnit 两表，并从已有 JSON 回填证据字节锚点；拒绝有损降级。
8. 原生 API/CLI、五语言、模型协议、迁移、边界和旧业务回归验证后停止。

## R4–R7 连续实施记录

用户随后批准一次完成剩余阶段，明确 R3 也未本地部署。当前累计代码不部署、不推送发布，保留 V1 默认与回退。

| 阶段 | 实施范围 | 验收重点 |
| --- | --- | --- |
| R4 | 已实现：audit/planning、skills、loop、tools、shared、ContextGateway | 五种驱动；跨文件多入口/路径；控制与歧义记录；无需 V1 候选 |
| R5 | 已实现：独立 initial_context、ChallengeOutput、cluster_key、ReflectionRecord | 独立上下文；反例主体/输入/路径与证据；不自动修改人工状态 |
| R6 | 已实现：cvss.calculate、FindingPublicationGateway、reporting、ReportGateway | 基础/时间/环境分值；人工决定不覆盖；版本化双报告、导出和覆盖缺口 |
| R7 | 已实现：TaskGraphSaver、任务租约与 fencing、Celery/sweep、quality | 新进程恢复、实际队列、并发提交、单项失败隔离、多语言与 V1 回退 |

R0 历史端口不等于实现。当前 R4–R7 的实际持久化与业务入口见代码和[验收报告](r4-r7-acceptance.md)，0012 六个新表均由对应运行流程实际使用，没有增加动态验证、PoC 或自动利用模块。
