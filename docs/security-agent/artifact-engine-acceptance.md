# Artifact Engine 批次验收报告

> 历史批次记录：旧运行入口已在后续清理中删除，当前状态以 [清理验收](retired-cleanup.md) 为准。
日期：2026-12-10。基线：[Full Rewrite Specification V1.0](full-rewrite-specification.md)。前序独立 Core：[历史验收](core-acceptance.md)。本批不进行生产部署，不切换旧入口，不清理用户数据库。

## 结论与范围

本批完成任务书第二十六部分的第三批 **Artifact Engine**：模型通过受限工具真实写 Markdown；Python 检查契约、文件、元数据和来源；同一 Operation / Session 修复失败文件；合格文件锁定；全部通过后发布完整 Manifest。

**未完成整个 Security Audit Agent，也未完成产品 Phase 1–3。** `artifacts_validated` 仅表示产物契约校验通过，API 始终报告 `stage_completed=false` 和 `product_audit_performed=false`。它不能代替信息收集、威胁建模、漏洞调查或四文件 A–E 语义验收。

最新上传任务书与已保存基线字节内容相同。附件 SHA256：`8377f819e9637a5d276db0b20a1e09c368f3d0573b3ca120d20a52e5d031d484`。仓库正文做了行尾空白规范化。

## 实现证据

下表路径均位于 `backend/app/security_agent`，不以目录存在作为实现证明。

| 要求 | 实际函数与行为 | 验证 |
| --- | --- | --- |
| 加载三个阶段 YAML | [contract_loader.contract / load_yaml](../../backend/app/security_agent/artifacts/contract_loader.py)：Pydantic 契约校验，拒绝重复键、别名、标签及跨阶段路径 | `test_exact_user_yaml_contracts_are_loaded`、`test_duplicate_keys_aliases_and_arbitrary_yaml_tags_are_denied` |
| 实际写入文件 | [ArtifactWriter.write](../../backend/app/security_agent/artifacts/writer.py)：只写契约精确路径；Python 写元数据；replace / append 生成不可变修订 | `test_real_write_validation_and_complete_manifest_with_no_static_scan`，native 与 json_actions 两种协议 |
| 长文与丢失更新控制 | `ArtifactWriter.write`：单次工具正文限制、append 必须匹配当前摘要；[attach_artifact_tools](../../backend/app/security_agent/tools/artifact_tools.py) 提供分页读取 | `test_writer_append_requires_current_hash_and_metadata_is_program_owned`、API 分页测试 |
| 文件真实性与完整性 | [ArtifactStore.read / verify_bundle](../../backend/app/security_agent/artifacts/store.py)：路径/符号链接防护、真实文件 SHA256 / 大小、完整目录 | `test_symlink_and_content_tamper_are_rejected_without_touching_outside`、`test_manifest_and_revision_tampering_are_detected` |
| 章节、格式、非空检查 | [ArtifactValidator.validate / sections / substantive](../../backend/app/security_agent/artifacts/validator.py)：排除围栏/注释假标题；拒绝空表、空字段、占位内容 | `test_contract_rejects_empty_structures_forged_metadata_and_locations` |
| 不能虚构程序来源 | [ArtifactWorkspace.receipt / disclose](../../backend/app/security_agent/artifacts/workspace.py) 签发并记录真实交付；[ReferenceResolver.resolve / check](../../backend/app/security_agent/artifacts/references.py) 校验作用域、摘要、代码路径和位置 | 未知/未交付来源、伪造行号/元数据测试；元数据不证明函数行为 |
| 完整 Manifest | [manifest.publish / StageCompletionGate.verify](../../backend/app/security_agent/artifacts/manifest.py)：精确必需路径集合、同 Operation/快照/会话、实际目录、各修订及摘要 | 完整文件断言、外部 Operation 拒绝、摘要篡改检测 |
| 局部修复 | [ArtifactWorkspace.validate_submission / repair](../../backend/app/security_agent/artifacts/workspace.py) 和 [plan_repair](../../backend/app/security_agent/artifacts/repair.py)：锁定合格文件、只修失败项、初次失败后最多三轮 | 五种失败输入的定向修复，合格文件 ID / 字节 / 摘要不变；恶意覆盖拒绝 |
| 保持原会话和预算 | [StageExecutor.repair_checkpoint](../../backend/app/security_agent/core/stage_executor.py)：原生 LangGraph update_state 继续原消息，不创建替代 Session | `test_repair_can_resume_in_recreated_executor_without_rerunning_prior_collection`、同 Session 断言 |
| 修复耗尽暂停 | `plan_repair`、[operation.control](../../backend/app/security_agent/core/operation.py)：保留错误/文件/Checkpoint，resume 不重置次数 | `test_three_repair_limit_pauses_and_retains_all_records` |
| 上游只读与阶段隔离 | `ArtifactWorkspace.__init__ / read_upstream / disclose`：只授权相同 Operation 的先前完整 Manifest，完整读取实际字节窗口后才算已读 | `test_downstream_requires_complete_validated_upstream_manifest`、`test_partial_or_omitted_windows_do_not_count_as_reading_the_upstream`、UTF-8 边界测试 |
| 失去租约不能提交 | [orchestrator.execute](../../backend/app/security_agent/core/orchestrator.py) 将记录、事件、Checkpoint 放在同一事务；`operation.fence` 刷新 ORM 状态核对 owner/generation；失败清理本步骤文件 | PostgreSQL 写入中和发布中两种真实接管测试，旧 Worker 无提交，新 Worker 可继续 |
| 独立任务执行 | [worker / tasks](../../backend/app/security_agent/worker.py) 的独立 Celery 应用及 security-agent 队列 | `test_artifact_engine_runs_in_actual_independent_celery_worker`，使用真实 Redis / PostgreSQL 和 Worker 子进程 |
| 可查询实际产物 | [api](../../backend/app/security_agent/api.py) 的 artifacts / content / manifest 只读接口，no-store、Operation 作用域检查、内容摘要核验 | `test_artifacts_and_manifest_are_visible_with_scope_and_no_store`、`test_download_detects_tampered_bytes` |
| Mock 明确标注 | [artifact_mock.response](../../backend/app/security_agent/gateways/artifact_mock.py)：真实调用写工具，但所有模拟结果带 simulation | `test_simulated_files_are_explicit_and_do_not_claim_phase_completion` |

程序只能核验上述结构、来源与完整性，不能据此宣称所有 Markdown 自然语言内容正确。尚未接入真实 Evidence Store；`evidence://` 默认拒绝，避免用元数据或模型文字冒充代码证据。

## 数据迁移与并发修正

[0014](../../backend/alembic/versions/0014_security_agent_artifacts.py) 仅增量新增 `security_agent_artifacts`、`security_agent_manifests` 两张实际使用的表，以及 WorkItem.artifact_state。没有重建旧业务表或清空数据。

[test_incremental_artifact_upgrade_preserves_core_checkpoint_and_blocks_loss](../../backend/tests/security_agent/test_artifact_migrations.py) 在 SQLite 和 PostgreSQL 中执行真实 Alembic：停留 0013，写入历史 Core Operation / Checkpoint，升级 head，确认原数据不变，运行产物闭环，再验证有数据时降级被拒绝。原有 V1/V2 数据保护测试同时保留，仅更新 head 为 0014。

并发测试发现并修正一处实质问题：`SELECT FOR UPDATE` 不会自动刷新 SQLAlchemy Session 已缓存的 WorkItem 属性。长模型请求之后，旧对象可能仍持有原租约代次。`fence` 对 Operation / WorkItem 都使用 `populate_existing=True`，锁定后重新读取数据库当前值；两个 PostgreSQL 接管场景证明旧执行的文件、记录、Manifest 和 Checkpoint 均不能提交。

这里采用不可变文件和提交失败补偿，不宣称数据库与文件系统具备跨介质原子事务。进程被强制终止可能留下未被数据库引用的修订；它们不能成为有效 Manifest。后续运行维护可增加孤立修订清理，不应删除已提交文件。

## 测试结果

本批最终验证：

- 全量后端：**467 passed**，耗时 368.94 秒，无失败、无跳过。包含真实 PostgreSQL / Redis 条件测试；已配置全部旧 V2 与新 Agent 集成测试 URL。
- 全量收集后新增的分页 / UTF-8 / API 针对性测试：**8 passed**。
- 新 Agent 最终专项回归：**112 passed**，耗时 50.79 秒，包含上述新增测试、真实 Worker、PostgreSQL 租约接管及双数据库迁移测试，无失败、无跳过。
- 前端 `npm run build` 通过；`npm run test:agent-progress` 通过。未修改 Vue 前端主体。
- Compose 默认配置、security-agent-core profile、application 覆盖组合：`docker compose config --quiet` 均通过。
- `check-security-agent-boundaries.py` 与 `check-agent-v2-boundaries.py` 均通过：全新实现未调用 V1/V2 内部工作流、State 或候选调查逻辑。
- 构建 Python wheel 并逐字节核对 **95 个** Security Agent Python / Markdown / JSON / YAML 资源，含三个阶段契约；构建与核验通过。
- 真实内部模型脚本已扩展 artifact_contract / core_probe 两种 scope，编译及帮助检查通过；**没有运行真实内部模型**。

全量测试有 316 条既有依赖弃用警告，主要涉及 Starlette / AnyIO、Tree-sitter；没有用跳过测试绕开失败。HTTP MockTransport 和模拟模型仅证明协议与机制，不证明漏洞发现效果。

## 还没有实现的产品能力

| 文档批次 | 本批状态 | 下一步验收依据 |
| --- | --- | --- |
| Agent Core | 历史已交付，本批回归保留 | 独立循环、工具权限、Checkpoint、可追踪执行 |
| Artifact Engine | 本批实现，等待人工验收 | 实际产物、结构校验、有限修复、完整 Manifest、隔离与持久化 |
| Phase 1 信息收集 | **尚未完成** | 真实 LLM 元数据研判、框架/接口声明、轻量全历史 Git、任务拆分；禁止普通函数体与调用链 |
| Phase 2 威胁面 | **尚未完成** | 真实主体/输入/边界/敏感操作/声明控制/场景及五份产物，引用已校验上游 |
| Phase 3 漏洞识别 | **尚未完成** | 全量覆盖、五驱动主动调查、双向路径、安全控制核查、程序代码证据和 Finding |
| 四文件 A–E / 五语言 / 内部模型 | **未验收** | 按任务书正负例，使用真实内部模型执行，不能以模拟通过替代 |

特别说明：本批的阶段 YAML、模板和合成五文件输出不等于对应产品阶段已实现。直接上传独立新 API 已不依赖静态扫描，但用户正在使用的旧前端扫描入口未被切换。本批代码不是完整重部署包。

## 内网验证与停止点

开发环境填入自己的 OpenAI 兼容配置，使用 [脚本](../../scripts/test-security-agent-model.py)：

```bash
backend/.venv/bin/python scripts/test-security-agent-model.py \
  --scope artifact_contract --protocol native \
  --report /tmp/security-agent-artifacts-receipt.json
```

仅创建临时 SQLite 和合成 ZIP；实际 Markdown、错误和脱敏交互保存在独立本地输出位置。成功表示真实模型能够完成引擎契约，不表示漏洞审计正确。内部模型不支持原生工具时显式改用 json_actions，不猜测协议能力。敏感凭据通过环境变量提供，不写入回执。

任务书第三十部分要求：**“每个阶段完成后运行测试并停止等待验收。”** 本批到此停止；人工验收后下一批为 Phase 1，不提前实施 Phase 2/3 或未来 Phase 4–6。
