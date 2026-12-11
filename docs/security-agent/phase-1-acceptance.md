# Phase 1 信息收集验收报告

> 历史批次记录：旧运行入口已在后续清理中删除，当前状态以 [清理验收](retired-cleanup.md) 为准。
日期：2026-12-10。基线：[Full Rewrite Specification V1.0](full-rewrite-specification.md)。前序：[Core](core-acceptance.md)、[Artifact Engine](artifact-engine-acceptance.md)。本批范围、限制与内网验证命令见[实现说明](phase-1.md)。

## 验收结论与边界

本批实现 Phase 1 的工程闭环：独立快照入口 → 受限声明与 Git 元数据 → 分批独立 LLM 子任务 → 主模型统一 Project Profile → 五份真实 Markdown → 联合门禁 → phase_1_completed。完成后停止。

真实 OpenAI 兼容 Adapter 已用于该执行路径，并通过 HTTP 协议夹具验证 native 与 json_actions。**Cloud 没有可用内部模型连接及凭据，真实内部模型的项目理解和文档质量尚未验收。** 模拟路径明确带 simulation；测试通过不等于语义质量合格。

没有实现 Phase 2 威胁面或 Phase 3 漏洞识别；没有 Finding 发布、CVSS、最终漏洞报告、PoC、Challenge Review 或动态验证。本批没有修改 Vue 主体、切换用户当前扫描入口或部署用户服务器。

## 任务书逐项实现证据

| 要求 | 实际代码/函数 | 验证与限制 |
| --- | --- | --- |
| 独立 Agent，直接上传 | [api.upload / create_operation](../../backend/app/security_agent/api.py)，[operation.create](../../backend/app/security_agent/core/operation.py) | Phase 1 测试确认没有 ScanJob / Finding；不需要静态扫描候选 |
| 全量资产与稳定 ID | [RepositoryGateway.inventory](../../backend/app/security_agent/gateways/repository_gateway.py)、[ReconGateway.collect](../../backend/app/security_agent/gateways/recon_gateway.py) | 每个资产有稳定 UUID、完整 SHA256、类别、语言依据、组件、解析状态；包括第三方/生成/二进制 |
| 只读声明 | [project_python / project_tree / declarations](../../backend/app/security_agent/gateways/declarations.py) | 五语言函数体 canary 不进入工具结果或模型请求；不返回 snippet、callers、callees 或数据流 |
| 复用成熟语法能力 | `project_tree → app.analysis.parsing.AstParser.parse` | 只通过 Gateway 复用 Tree-sitter，未调用旧 Agent 工作流或候选调查 |
| 依赖/构建/部署 | [configuration / category / safe_value](../../backend/app/security_agent/gateways/configuration.py) | 解析已知声明格式，不执行 DSL/构建；拒绝 YAML 别名/标签和 XML Entity；命令正文不输出，凭据脱敏 |
| 接口与监听 | `project_python / project_tree / configuration` | REST、导出 API、CLI、WebSocket、消息监听、Go Unix Socket、协议等声明有程序路径/行号或明确 unknown；不把候选当成可达攻击路径 |
| 全部本地 Git 历史 | [GitMetadata.collect / run / config_projection](../../backend/app/security_agent/gateways/git_metadata.py) | 多分支、浅历史、不可达 Commit、真实路径及配置差异；无远程、hook、ext-diff、textconv 或普通函数 patch |
| Git 资源与隔离 | `GitMetadata.run / limits` | 固定配置、临时目录、协议禁用、CPU/内存/输出/时间上限；外部 worktree/alternates 拒绝，失败不冒充完整历史 |
| 真正多轮工具循环 | [StageExecutor.infer / dispatch / submit / compiled](../../backend/app/security_agent/core/stage_executor.py) | 原生 LangGraph 和结构化任务输出；模型请求工具 → Python 执行 → 实际交付 → 模型观察 |
| 大仓库任务拆分 | [ReconWorkspace.prepare / active_task / accept_task](../../backend/app/security_agent/phase1/workspace.py) | 按元数据字节数分批，独立 Task / Session；100 Java 文件全量清单验证 |
| 会话上下文隔离 | `StageExecutor.initial` 与 [attach_recon_tools](../../backend/app/security_agent/phase1/tools.py) | 子任务只读指定元数据；主会话读取结构化结果，不共享子任务对话；没有跨产品阶段切换 |
| 统一画像 | [ProjectProfile / GroundedAssessment / ComponentProfile](../../backend/app/security_agent/phase1/contracts.py)、`ReconWorkspace.accept_profile` | 语言集合、全部组件、声明依赖、事实/推断/未知与来源受校验；组件职责不得写成 observed |
| 五个实际文件 | `attach_recon_tools`、`ReconWorkspace.append_inventory`、既有 `ArtifactWriter.write` | 四个模型正文；完整资产表由模型请求程序写入，不能漏项或篡改 ID/摘要；实际文件/Manifest 查询 |
| 来源不能伪造 | `ArtifactWorkspace.receipt / disclose`、[ReferenceResolver.resolve / check](../../backend/app/security_agent/artifacts/references.py) | 拒绝未知、跨任务或未交付来源，代码行号仅接受程序声明位置；元数据不是漏洞证据 |
| 完成判定 | `ReconWorkspace.validate_completion → ArtifactWorkspace.validate_submission` | 所有任务、Profile、完整资产、资源缺口和五文件联合判定；模型口头完成不能越过门禁 |
| 失败隔离与人工重试 | [orchestrator.execute](../../backend/app/security_agent/core/orchestrator.py)、`api.retry_recon_task` | 单个任务失败其他任务继续，最终暂停；显式重试指定失败项，其他结果/预算不变，新会话重新读取元数据 |
| Checkpoint / fencing | `StageExecutor.compiled`、`operation.fence`、`orchestrator.execute` | 暂停恢复；PostgreSQL 旧租约失效后缓存/任务/Checkpoint 不能提交，新 Worker 继续 |
| 增量迁移 | [0015](../../backend/alembic/versions/0015_security_agent_recon.py) | 只增加 WorkItem.recon_state，未增加新表；真实 SQLite / PostgreSQL 保留旧记录并拒绝有数据的破坏性降级 |
| 可追踪执行 | EventBuffer、phase-1/tasks、events / trace / files / profile API | 子任务 Session、次数、状态、错误与结构化输出可查询；对话 opt-in，容量限制/脱敏/no-store |
| 模拟明确标识 | [recon_mock.response](../../backend/app/security_agent/gateways/recon_mock.py) | 只演示协议，不把模拟推断当成真实项目事实；来源元数据仍由程序实际采集 |

语法解析器内部需要读取源文件字节。验收断言的是普通函数体不会被提取、返回、送入模型或作为调查内容；没有声称完全不读取包含声明的物理文件。Go 注册点只投影白名单字面量和处理器名，不分析业务调用链。

## 数据与版本

- 数据库仍是独立 Core/Artifact 的五张实际表，0015 仅增量增加 recon_state。历史业务数据和旧 V1/V2 代码保留。
- 不可变元数据目录位于 reports 卷的 `<operation>/recon/<UUID>.json`；数据库保存摘要，读取时校验 scope / SHA256 / size。
- 子任务与主会话使用现有 LangGraph JSON Checkpoint；SQL 和文件提交沿用租约 fencing 与失败补偿。
- 预处理单独提交，下一次投递才开始模型调用；避免一次 Worker 步骤同时承担完整元数据收集与模型等待。
- Python/Docker 运行依赖新增 Git 与 CA。已修改 Dockerfile；本批不制作用户重部署包，后续离线部署需更新运行镜像。

## 测试与构建

- 完整后端：**503 passed**，396.09 秒，无失败、无跳过；全部旧 V2 / 新 Agent PostgreSQL 和 Redis 条件测试均已配置并实际执行。
- 全量收集后补充/确认 Git 不可达 Commit、声明隔离等：**19 passed**；指定失败任务重试接口：**3 passed**。这些与全量测试有重叠，不相加作为总数。
- 新 Agent **最终专项回归：148 passed**，80.93 秒，无失败、无跳过。覆盖最新的专业元数据工具来源权限修正，以及新增 Git 不可达 Commit 用例；与全量回归存在重叠。其后 Git 路径边界补测 **8 passed**，覆盖 checkout.git/.git 根目录识别。
- 前端 `npm run build` 与 `npm run test:agent-progress` 均通过。
- Compose 默认、security-agent-core profile、application 覆盖配置均校验通过。
- 两套架构依赖检查均通过；未引入旧 Agent 内部依赖或人工状态写入。
- 最新 Python wheel 构建通过，逐字节核对 **104 个** Security Agent Python / Markdown / JSON / YAML 资源全部与源码一致。
- 最新后端 Docker 镜像构建通过，包含 Git 2.47.3 / CA；容器在 UID 10001、只读根文件系统、无网络、无 capabilities、512 MiB 内存下完成五语言模拟信息收集与五份实际产物校验。该容器测试只验证机制，不代表真实内部模型语义通过。
- 真实内部模型：**未执行**；已提供保留实际产物与脱敏回执的内网验证脚本。

完整后端有 498 条依赖弃用警告，主要来自已有 Starlette/AnyIO 与 Tree-sitter API；没有跳过核心测试。

首轮全量测试曾有三处失败：运行期间补充了 policy.recon_metadata_seconds，主测试进程仍持旧 Schema，而新 Worker 子进程从磁盘读取新 Schema，触发严格 extra_forbidden。没有放宽 Schema 或跳过测试；统一版本后重新执行完整测试。该情况也说明开发升级时应同时更新 API 和 Worker，不能混用状态契约不同的进程。

最终审查修正了专业元数据工具的来源授权：子任务可以引用当前任务内 detect_language / detect_framework 等合法工具返回的程序来源，仍拒绝其他任务来源；相应声明行号只来自程序投影。专项回归新增实际工具交互用例，避免合法模型调用被误拒。

本批主要新增测试：

- [test_phase1_metadata.py](../../backend/tests/security_agent/test_phase1_metadata.py)：五语言与非 HTTP 声明、完整资产摘要、凭据/命令/普通函数体隔离、格式拒绝。
- [test_phase1_git.py](../../backend/tests/security_agent/test_phase1_git.py)：全部分支、浅历史、不可达 Commit、真实配置差异、外部引用拒绝和资源失败。
- [test_phase1_pipeline.py](../../backend/tests/security_agent/test_phase1_pipeline.py)：两种协议、独立会话、100 Java 文件、五语言闭环、暂停恢复、失败隔离、预算缺口不能完成、拒绝函数体工具、纠正无效 Profile。
- [test_phase1_api.py](../../backend/tests/security_agent/test_phase1_api.py)：只读画像/资产/任务、作用域、缓存篡改、指定失败任务人工重试。
- [test_phase1_migrations.py](../../backend/tests/security_agent/test_phase1_migrations.py)：0014→0015，历史 Checkpoint/Operation 保留，新 Phase 1 可运行，数据存在时降级拒绝。
- [test_phase1_queue.py](../../backend/tests/security_agent/test_phase1_queue.py)：真实 PostgreSQL/Redis/独立 Celery Worker，预处理租约接管回滚。

## 未验收与下一批

真实内部模型必须在内网按 [phase-1.md](phase-1.md) 中脚本执行并人工核对画像、接口、历史需求、来源与未知项。HTTP MockTransport 仅验证协议，模拟流程只验证机制；不能作为真实代码理解或漏洞发现证明。

解析器覆盖已知声明模式，运行期动态注册、复合框架语义和宏展开仍有未知项；大项目受明确预算约束，不能宣称无限规模。资源造成的目录/历史缺口不能通过完成门禁。所有信息收集输出都没有确认漏洞的权限。

依据任务书第三十部分 **“每个阶段完成后运行测试并停止等待验收”**，本批结束后停止。下一批为 Phase 2 威胁面分析；未自动进入，也没有进行生产部署。
