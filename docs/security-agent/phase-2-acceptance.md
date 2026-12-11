# Phase 2 工程验收报告

日期：2026-12-11。范围：Full Rewrite Specification V1.0 的 Phase 2 威胁面分析。开发分支：`rewrite/security-agent-phase2-20261211`，基于旧代码清理提交 `7f2654d`。未合并 main，未操作用户内网部署，不进入 Phase 3。

## 交付对照

| 要求 | 实际实现与入口 | 验收 |
| --- | --- | --- |
| 新阶段独立 LLM 会话 | `phase2/transition.begin_phase_two()`；全新主 Session，冻结阶段 Skill/契约 | 同 Operation 保留 Phase 1；重复启动不重复建会话 |
| 真实模型多轮工具循环 | `core/stage_executor.StageExecutor`；Phase 2 独立 Prompt、白名单；`ModelGateway` 复用 OpenAI Adapter | native / json_actions 均通过 HTTP 协议夹具；无 Mock 自动降级 |
| 只使用声明级输入 | `gateways/threat_gateway.ThreatGateway.collect()` | 五语言、无静态候选、函数体 canary 未交付；没有函数体/调用图工具 |
| 攻击者、输入、边界、敏感操作、控制、场景 | `phase2/contracts.py`；`ThreatWorkspace.accept_context()` / `accept_task()` | 全部输出 Pydantic 校验，事实/推断/未知分离，场景与共享实体的关联检查 |
| 全部已收集接口评估 | `ThreatWorkspace.prepare()` / `accept_task()` / `publish_model()` | 接口集合精确匹配，不能省略、重复或替换为其他接口；无接口明确未知 |
| 统一可验证元数据证据 | `evidence.MetadataEvidenceStore`、`DocumentStore` | 同快照/Operation、程序 UUID、路径/声明行号、文件/内容摘要、实际交付权限 |
| 独立批次与共享威胁上下文 | `phase2/execution.turn()` | 不共享子任务对话；共享上下文冻结，版本与内容摘要绑定 |
| 版本化结构化模型 | `ThreatWorkspace.publish_model()` / `published_model()` | 不可变 JSON，版本 UUID、接口全覆盖、实体 UUID、输入摘要及证据保留 |
| 五份实际 Markdown | `write_artifact` / `ArtifactWorkspace.validate_submission()` | 精确五份、完整章节、中文正文要求、逐文件 Evidence + 上游产物引用 |
| 上游真实读取 | ArtifactWorkspace 既有分页交付证明 | 五份 Phase 1 文件必须完整读取，截断和部分页不授予权限 |
| 有限产物修复 | `workspace.repair()` 与原主会话检查点 | 通过文件只读，最多三次修复，耗尽暂停 |
| 故障与恢复 | WorkItem 主检查点 + threat_state 子任务检查点；指定 retry API | 单任务失败不阻止其他批次，最终阻止假完成；重试不重置预算或成功结果 |
| 取消与租约隔离 | `core.operation.fence()`、统一事务与文件回滚 | PostgreSQL 下在途取消/租约失效不能发布缓存或任务状态 |
| 数据保护 | 增量迁移 `0016` | 无新增表；仅增加实际使用的 threat_state；保留 Phase 1 状态、产物、Manifest 与事件 |
| 人工裁决边界 | 不导入 FindingReview，不提供 Finding 发布/状态工具 | 不生成 Finding，不修改人工审核；依赖检查通过 |
| 前端最小接入 | `NewScan.vue`、`SecurityOperation.vue`、任务列表 | 新上传执行两阶段，旧 Phase 1 可继续；查看模型/任务/失败重试/产物 |

## 已执行验证

完整后端测试在独立 PostgreSQL 17 / Redis 7 测试服务下运行；所有依赖服务测试均启用，无跳过：

```text
265 passed, 301 warnings in 187.19s
errors=0 failures=0 skipped=0
```

新增 Phase 2 测试位于 `backend/tests/security_agent/test_phase2_*.py`，涵盖：

- Python、Java、C、C++、Go，两种 OpenAI 工具协议，主/子 Session 隔离。
- 未扫描快照直接启动；无接口、不足证据时保留未知而不虚构 Web 模型。
- 完整场景链、实体引用与程序 ID、控制不得断言有效、不得确认漏洞。
- 伪造证据/代码路径/行号/组件、未读输入、遗漏接口、错误场景关联均拒绝。
- 截断结果不计入读取或证据权限；输入文档与证据篡改检测。
- 每份 Markdown 必须同时有 Evidence 和上游产物引用。
- 暂停恢复，失败任务隔离、精确重试、成功结果和累计调用预算保留。
- SQLite / PostgreSQL 从 0015 升级，原 Phase 1 数据保持一致；完整执行 Phase 2；拒绝破坏性降级。
- PostgreSQL 并发取消/租约过期后旧 Worker 的缓存与检查点回滚。
- 独立真实 Celery 进程通过 Redis 执行 Phase 1 → Phase 2，十份产物，未创建 Phase 3。

其他验证：

| 检查 | 结果 |
| --- | --- |
| 前端 TypeScript + Vite 生产构建 | 通过 |
| 架构依赖检查 `scripts/check-security-agent-boundaries.py` | 通过；不依赖旧 Agent，不绕过 Gateway，不操作人工状态 |
| 新模块 Ruff F 类检查 | 通过 |
| Docker Compose 配置与部署脚本语法 | 通过；提供测试占位密码后校验，不输出实际配置凭据 |
| 后端 Dockerfile 完整镜像构建 | 通过；Cloud 代理 CA 使用既有 build_ca secret 注入，未关闭 TLS 校验 |
| 新镜像内使用默认非 root 用户执行两阶段 | 通过；40 个步骤，最终 phase_2_completed，明确 simulation=true |
| 应用更新包生成与校验 | 通过；包含当前 Agent、0016、前端和文档；本批不新增 Python/npm 运行依赖 |
| Chromium + Nginx + FastAPI + 独立 Celery + PostgreSQL/Redis | 通过；实际 ZIP 上传，2 个声明接口全部评估，10 份验证产物，页面无脚本错误 |

本地回归命令（数据库/Redis 必须是专用开发实例）：

```bash
cd backend
SECURITY_AGENT_TEST_DATABASE_URL='<测试 PostgreSQL URL>' \
SECURITY_AGENT_TEST_REDIS_URL='<测试 Redis URL>' \
.venv/bin/python -m pytest -q
cd ../frontend
npm ci
npm run build
```

301 条 warning 来自现有依赖的弃用提示，未跳过或降低核心断言。测试夹具中的模拟内容明确标记；HTTP 夹具验证协议及执行门禁，不证明内部模型语义能力。

## 限制与待人工验收

Cloud 没有内部模型凭据和连通条件，**未运行真实内部模型语义验收**。不能将这份报告视为已经证明攻击者识别、信任边界、控制地图或场景研判的准确率。

内网开发环境可运行 `scripts/test-security-agent-model.py --scope threat_surface`；完整配置、产物位置和接口见 [phase-2.md](phase-2.md)。人工应逐条检查攻击者是否适用、接口是否完整、推断是否有声明依据、控制是否保留未知，以及场景前提是否可信。非中文、冗余或语义错误仍需据真实模型响应调优，结构门禁不能替代语义验收。

当前任务按批顺序执行；每个任务有独立检查点与失败隔离，但没有宣称接口分析并行或任意大仓库不受预算限制。超限显式记录失败/暂停，不能跳过接口后标记完成。

不读取普通函数体，不调查内部数据传播或双向调用链，不确认漏洞、不发布漏洞报告，不实现 PoC、自动利用、动态验证、Challenge Review 或 False Positive Reflection。以上不是本批已实现功能。阶段结束后停止，等待批准下一批。
