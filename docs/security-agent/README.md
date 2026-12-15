# Security Agent · 历史三阶段实现

> 此目录用于维护旧操作与核对历史验收。新建 Web 项目使用 [CodeAgent 审阅](../architecture.md)，对应 [离线手册](../codeagent-web-review.md)。

[任务工作台、权限、人工审核和安装](operations-console.md)

[对照原差距清单逐项核对交付范围](optimization-status.md)

[运行诊断、检查点恢复、离线升级及可选流式配置](runtime-recovery.md)

该三阶段版本的 AI 核心为 `backend/app/security_agent`，不依赖 V1/V2 的工作流、State、Prompt 或候选调查逻辑。正式基线是 [Full Rewrite Specification V1.0](full-rewrite-specification.md)。

本批完成前三阶段的工程实现：

1. [Phase 1](phase-1.md)：受限声明、配置、本地 Git 元数据、独立 LLM 子任务、统一 Project Profile、全量资产及五份 Markdown；禁止普通函数体与调用链。
2. [Phase 2](phase-2.md)：LLM 研判攻击者、输入、边界、敏感操作与控制声明，对全部接口评估，保存版本化共享威胁模型及五份产物；仍禁止内部传播和漏洞确认。
3. [Phase 3](phase-3.md)：所有支持文件的基础审计、五种主动调查、独立专业多轮会话、双向关系与控制核查、真实代码证据、Python CVSS 3.1、中文安全候选及五份产物。

真实内部模型的语义质量尚未通过内网验收。Mock 只做明确标记的 simulation，不能代表真实漏洞检出。阶段完成不等于项目无漏洞，也不代替人工最终裁决。

## 架构与边界

Operation → 独立 Celery 队列 → Orchestrator → LangGraph 阶段主会话/专业子任务 → Python ToolRegistry → Gateways → 模型、元数据和成熟分析底层。阶段之间只传已校验的结构数据及产物，不共享对话。

两种协议（原生 Function Calling、显式 JSON actions）均执行 Python 输入/输出校验、阶段/角色白名单、超时与预算、证据交付门禁。所有工具有执行事件；可选原始对话轨迹有分页、容量限制、凭据脱敏和 no-store，不承诺获得模型服务未返回的内部推理。

Checkpoint 采用 LangGraph JSON；数据库租约、generation fencing 和重复投递保护防止取消后或旧 Worker 发布结果。Phase 2/3 主会话汇总前归档原文，以同 Session 的结构化续接恢复，累计预算和已读取凭据不重置。

上传直接创建 Snapshot/Operation，不创建虚假静态 ScanJob，不等待静态任务。Phase 3 可调用辅助 Semgrep；CodeQL Adapter 当前不存在，明确记为 unsupported。AST/关系/近似流通过新的 CodeGateway 复用成熟底层；近似关系不等于可利用证明。

不提供 Shell、任意网络访问、项目代码执行、PoC、动态验证或自动利用。不执行未来 Phase 4–6、Challenge Review、False Positive Reflection、最终双报告。候选不自动写入现有 Finding/FindingReview，也不修改人工状态。现有业务、通用报告和规则扫描能力保留。

## 本地开发运行

沿用 Python 3.12、Git/CA、PostgreSQL、Redis、Celery、LangGraph、Pydantic、SQLAlchemy、PyYAML、Tree-sitter 与 Semgrep。前端沿用 Node.js 24，无新增 npm 依赖。全部依赖以 backend/pyproject.toml 与 frontend/package-lock.json 为准。

仅在独立开发数据库执行：

```bash
cd backend
python -m venv .venv
.venv/bin/pip install -e '.[test]'
export AUDIT_DATABASE_URL='<开发 PostgreSQL SQLAlchemy URL>'
export AUDIT_STORAGE_ROOT='<开发上传目录>'
export AUDIT_SECURITY_AGENT_ARTIFACT_ROOT='<开发产物目录>'
export CELERY_BROKER_URL='<开发 Redis URL>'
export AUDIT_SECURITY_AGENT_ENABLED=true
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8090
```

使用相同环境变量在另一个终端启动独立 Worker：

```bash
.venv/bin/celery -A app.security_agent.worker:celery worker -Q security-agent --concurrency=2 --beat \
  --schedule=/tmp/security-agent-development-beat.db --loglevel=INFO
```

Compose 的 API、Agent Worker、Scanner Worker 分开运行；Agent 使用独立应用及 security-agent 队列。没有 Worker 时可运行开发 CLI：`python -m app.security_agent.cli <operation-id>`，受原 Operation 预算约束，最多停止在 Phase 3。

```bash
curl -fsS http://127.0.0.1:8090/api/v1/security-agent/uploads \
  -F project_name=audit-demo -F execution_mode=simulation \
  -F execution_scope=full_audit -F auxiliary_static=false \
  -F trace_enabled=true -F archive=@demo.zip
```

默认新上传为 full_audit，自动执行 Phase 1→2→3；information_collection 和 threat_surface 可显式选择并分别停止。已有快照用 POST `/api/v1/security-agent/operations` 创建任务，execution_kind 决定范围。HTTP 只创建和派发，长任务在 Worker 执行。Broker 不可用时任务保存为 queued、dispatched=false，可 recover 或由 sweep 恢复。

## 模型配置

```dotenv
AUDIT_LLM_PROVIDER=openai
AUDIT_LLM_BASE_URL=http://<内部服务>/v1
AUDIT_LLM_MODEL=<模型名称>
AUDIT_LLM_API_KEY=<自行填写>
AUDIT_LLM_TIMEOUT=30
# 可选，响应数据读取等待 1–600 秒；留空沿用 TIMEOUT。
AUDIT_LLM_READ_TIMEOUT=
AUDIT_LLM_MAX_OUTPUT_TOKENS=8000
AUDIT_SECURITY_AGENT_TOOL_PROTOCOL=native
```

`AUDIT_LLM_TIMEOUT` 仍为 1–60 秒。响应读取较慢可显式设置 `AUDIT_LLM_READ_TIMEOUT=600`；该参数不改变模型身份，已有主汇总失败任务可保留子任务重试。大于 60 秒时关闭同次模型调用的自动网络重试，Worker 执行时限与租约按读取等待同步扩展，原任务累计预算继续有效。连接、写入和连接池超时继续使用原 TIMEOUT。

不支持原生工具时显式选择 json_actions，不自动猜协议。真实模型未配置时直接报错，不回退 Mock。上下文按序列化 UTF-8 字节保守限制，不声称等于 Token；大项目必须结合模型上下文能力设置预算。默认上传 128000 字节，创建 Operation 可显式配置，最大 256000。输出受 max_tokens 限制；局部失败保留诊断字段，不把失败当成无漏洞。

## 查询、控制与产物

- GET `/api/v1/security-agent/capabilities`
- GET `/api/v1/security-agent/operations/{id}`
- GET `/api/v1/security-agent/operations/{id}/events?after=0&limit=50`
- GET `/api/v1/security-agent/operations/{id}/trace?after=0&limit=20`
- GET `/api/v1/security-agent/operations/{id}/artifacts?latest=true`
- GET `/api/v1/security-agent/operations/{id}/artifacts/{artifact_id}`
- GET `/api/v1/security-agent/operations/{id}/manifest?phase=3`
- POST `/api/v1/security-agent/operations/{id}/control`：pause / resume / cancel
- POST `/api/v1/security-agent/operations/{id}/recover`

Phase 3 还有覆盖、任务、候选、证据、失败重试和显式带缺口收尾 API，详见 [phase-3.md](phase-3.md)。界面展示阶段进展、文件与字节覆盖、调查数量、中文候选标题/总结和真实代码。部分失败不会伪装成正常完成。

Markdown 具有 YAML 头、不可变修订、可信来源引用和完整 Manifest。修复保持同阶段 Session，只改失败文件；合格文件和上游产物只读。程序生成的资产、覆盖、候选清单不能被模型替换成摘要。

## 数据与更新

五张实际使用表：security_agent_operations、security_agent_work_items、security_agent_events、security_agent_artifacts、security_agent_manifests。0013/0014 创建 Core/产物表；0015/0016/0017 分别仅增加 recon_state、threat_state、audit_state JSON 列。有数据时拒绝破坏性降级。

没有清理用户数据库或操作部署。本批未增加运行依赖；本地安装与应用升级分别见上级 clean-deployment.md、application-updates.md。用户服务器仍需独立安排更新，不能把 Cloud 测试当成已部署。

## 验收

[Phase 3 验收报告](phase-3-acceptance.md) 区分工程测试与真实模型质量。A–E 夹具位于 fixtures/ae，内网执行：

```bash
python scripts/test-security-agent-ae.py --protocol native --output /data_disk/security-agent-ae-new
python scripts/test-security-agent-model.py --scope full_audit --archive project.zip --report /data_disk/model-smoke.json
```

必须先填写真实 OpenAI 兼容配置。脚本使用临时数据库，不接触部署数据、不执行仓库源码；A–E 任一检查失败返回非零。Cloud 中的固定响应测试只证明协议、证据和门禁，不能替代这项验收。
