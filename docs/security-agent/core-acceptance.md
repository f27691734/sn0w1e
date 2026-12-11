# Agent Core 历史验收记录

> 历史批次记录：旧运行入口已在后续清理中删除，当前状态以 [清理验收](retired-cleanup.md) 为准。
本记录对应提交 306617d；当前新增能力见 [Artifact Engine](artifact-engine.md)。

日期：2026-12-10。对应用户批准的全新重写任务书第二十六部分“Agent Core”批次。

## 执行范围

新模块为 `app.security_agent`。旧 V2 信息收集补强的未提交工作保留在原工作目录，新工作树从已发布提交 2f51ff9 创建，没有将其作为业务基础。用户已允许清理本项目数据并重部署；本轮只在开发工作区和一次性测试数据库执行，没有连接或清理用户环境。

## 已实现与程序证据

| 能力 | 文件与实际入口 | 验证 |
| --- | --- | --- |
| 不依赖静态扫描的上传 | api.upload → RepositoryGateway.accept_upload → operation.create | 断言不存在 ScanJob，无静态任务派发 |
| 独立状态 | core/state.py OperationState / SessionState | 请求、模拟标识、预算及提交作用域校验 |
| 阶段隔离 | SkillLoader.catalog / initial / resource | 禁止读取其他阶段手册、提前加载角色和越权路径 |
| 多轮模型/工具 | StageExecutor.infer / dispatch / submit | 两种 HTTP 协议分别恢复执行，多次工具反馈后再次调用模型 |
| 模型适配 | ModelGateway.complete | 原生工具、JSON actions、有限瞬态重试、401 不重试、配置错误不降级 |
| 工具边界 | ToolRegistry.execute / core_tools | 输入和输出校验、六种状态、超时、未知工具、跨快照 File ID 拒绝 |
| 非完整/截断结果 | context_manager.bounded_result | 原子截断标记，不交付被省略的 Evidence ID |
| 原生 Checkpoint | SessionCheckpointer / StageExecutor.step | JSON 序列化、会话绑定、新进程恢复，不使用 pickle |
| 租约与恢复 | operation.claim / fence / reserve_model_attempt | PostgreSQL 并发领取、过期代次、重复投递、调用预算先持久预留 |
| 暂停、取消 | operation.control / orchestrator.execute | 在途暂停允许保存只读进度；取消后禁止提交；不同运行失败隔离 |
| 执行记录 | EventBuffer / events / trace API | 默认无原始轨迹，开启后分页读取，脱敏、no-store 和总量上限 |
| 数据迁移 | 0013_security_agent_core.py | SQLite/PostgreSQL 累计升级、模型差异检查、无损降级及拒绝破坏性降级 |
| 旧核心隔离 | check-security-agent-boundaries.py / test_independence.py | 静态检查及运行时封锁 V1/V2 导入后，CLI 和独立 Celery 应用仍可启动 |

## 完成门禁

模型只能提交 StageSubmission；Core 保存为 awaiting_artifact_validation。API 明确返回 stage_completed=false、artifact_engine_available=false，capabilities 的 executable_product_phases 为空。

没有创建虚假 Markdown、漏洞结论、最终报告或未来阶段完成标记。Mock 输出及其事件明确 simulation=true。

## 验收分类

- 工程/协议测试：本批次必须通过。HTTP MockTransport 和本地 Redis/Celery/PostgreSQL 是可重复的运行机制验证，不是漏洞识别质量证明。
- 内部真实模型：Cloud 本轮未配置可用的内部 URL 和凭据，未执行。已提供 scripts/test-security-agent-model.py；只使用临时合成仓库及独立 SQLite。
- 四文件 A–E 与五语言漏洞语义质量：等待 Phase 3 实现后，以内部真实模型执行。当前不宣称通过。

## 当前尚未实现

Artifact Writer、YAML 产物校验、Manifest、定向修复、Phase 1 五产物、Phase 2 五产物、Phase 3 全量审计和主动调查、Finding 候选发布。前端没有切换默认扫描入口。

未来 Phase 4–6、动态验证、PoC、Challenge Review、False Positive Reflection 与最终报告收口不属于本次重写范围。

## 复测

```bash
cd backend
.venv/bin/python -m pytest tests/security_agent -q
.venv/bin/python ../scripts/check-security-agent-boundaries.py
.venv/bin/python ../scripts/check-agent-v2-boundaries.py
```

PostgreSQL/队列测试需给 SECURITY_AGENT_TEST_DATABASE_URL 和 SECURITY_AGENT_TEST_REDIS_URL 配置一次性测试服务。全量回归另使用项目既有 AUDIT_V2_* 测试变量，绝对不要指向业务数据库。

本批次验收后停止，等待批准再实施 Artifact Engine。

## 本轮实际验证结果

- 全量后端回归：418 passed，0 skipped。包含 SQLite / PostgreSQL 迁移、真实 Redis / Celery、既有业务及新 Core。
- 将新 Worker 的 Celery 应用、队列与恢复调度彻底分离后，针对受影响的 Core、旧队列和部署接口重新验证：71 passed，0 skipped；其中新 Core 为 62 项。独立 CLI 和 Worker 的进程启动测试都会阻断旧 Agent 导入，Worker 还阻断 app.worker 导入。
- 前端：npm run build 与 npm run test:agent-progress 通过；本批未修改前端主体。
- Compose：默认配置、应用覆盖配置及 security-agent-core profile 均通过 config --quiet。
- 架构：新 Security Agent 和原 V1/V2 两套依赖边界检查均通过。
- Python Wheel：实际构建成功，逐文件核对新核心及可信 Skill 资源字节与源码一致。
- git diff --check 通过。

迁移检查中发现并修复 SQLite 部分降级问题；旧测试仅更新 head 版本断言 0012 → 0013，原有数据保护检查完整保留。还验证了重复消息不会对活跃租约反复入队。测试服务为 Cloud 中本批创建的 PostgreSQL / Redis 临时容器，不是用户环境。

内部真实模型未在 Cloud 执行；不能将上述协议测试等同于漏洞识别质量验收。
