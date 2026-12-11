# Security Audit Agent 全新重写

设计基线：[用户完整任务书](full-rewrite-specification.md)。[本批验收报告](phase-2-acceptance.md)。当前批次：**Phase 2 威胁面分析**，流程和边界见[实现说明](phase-2.md)。Phase 1–2 工程闭环已实现，真实内部模型语义尚待内网验收；Phase 3 未实现，未进行生产部署。

本次核心代码位于 `backend/app/security_agent`，禁止导入 `app.agent`、`app.agent_v2` 内部模块。旧实现在本次清理后仅留在 Git 历史；重写不受其 State、候选选择、Prompt、结果表或发布流程约束。

## 当前交付

- 独立 Operation、阶段 Session、状态和预算契约。
- 按阶段白名单加载 Main Agent、Skill、执行手册及按需资源。
- 新 LangGraph 多轮循环：模型 → Python 工具 → 真实结果 → 模型。
- 原生 Function Calling 与显式 JSON actions 协议，两者都经过 Python 审批。
- 结构化工具输入、输出、权限、合作式截止时间和六种结果状态。
- 原生 LangGraph JSON Checkpoint；数据库租约、代次 fencing、重复投递保护。
- 独立上传/快照 API，不创建 ScanJob、不调用 Semgrep、不等待旧静态任务。
- 公开执行事件和显式开启的原始交互轨迹；容量限制、凭据脱敏、分页、no-store。
- 有界重试、调用/上下文/输出/迭代/工具/重复调用/活动时间预算。
- 五语言受限声明投影、依赖/构建/部署配置、全量资产和本地全部可用 Git Commit 元数据。
- 按元数据大小拆分的独立 LLM 会话、统一 Project Profile、事实/推断/未知隔离。
- 实际 Markdown 写入、YAML 契约、来源校验、不可变修订和完整 Manifest。
- 同 Operation / Session 有限修复，合格文件只读，上游产物只读与完整读取检查。
- 五张实际使用的数据库表，增量迁移 `0013`–`0016`；0015/0016 分别只新增 WorkItem.recon_state/threat_state。

当前工具允许元数据枚举、受限声明/依赖/构建/部署/Git 元数据、当前阶段 Skill 资源和受限产物读写。没有一般源代码读取、Shell、网络访问、Finding 发布和人工状态修改工具。

## 明确的完成边界

显式 `core_probe` 模式仍只进入 `awaiting_artifact_validation`。显式 `artifact_contract` 模式用于文件契约探针，通过后进入 `artifacts_validated`。默认 `information_collection` 执行真实 Phase 1 工作流，工程门禁通过后进入 `phase_1_completed`，并停止。新上传使用 `threat_surface`，执行 Phase 1 → Phase 2，最终停在 `phase_2_completed`。

`awaiting_artifact_validation` 不表示已写入 Markdown。`artifacts_validated` 表示契约中的实际文件已经写入且通过程序校验，**不表示项目审计阶段完成或所有自然语言判断真实**。Phase 1 不进行漏洞识别；Phase 3、完整安全审计和最终报告尚未实现。Mock 一律标记 simulation=true。

Stage 手册、能力、角色和模板是服务器可信执行资源，按用户任务书落盘；它们不是已执行的审计产物。Phase 4–6 没有可加载的执行文件或运行流程。

## 实际调用关系

```mermaid
flowchart TD
    Upload[ZIP 上传 / 已有 Snapshot] --> API[新 API 创建 Operation]
    API --> Queue[独立 Celery task]
    CLI[显式开发 CLI] --> Turn[Orchestrator 执行一个租约步骤]
    Queue --> Turn
    Turn --> Loader[阶段 Skill 白名单及版本冻结]
    Turn --> Recon[声明目录与独立模型子任务]
    Recon --> Graph[全新 LangGraph 主汇总会话]
    Graph --> Model[ModelGateway / 既有 OpenAI 传输]
    Model --> Tool[新 ToolRegistry]
    Tool --> Meta[只读 RepositoryGateway]
    Meta --> Model
    Graph --> Checkpoint[JSON Checkpoint + fencing 提交]
    Tool --> Writer[受限 Markdown Writer]
    Graph --> Gate[Artifact Validator / 有限修复]
    Gate --> Manifest[Phase 1 完整 Manifest]
    Manifest --> Threat[独立 Phase 2 主会话与接口评估]
    Threat --> Complete[威胁模型 + 五份产物 / phase_2_completed]
```

一次模型会话只处理一个阶段或子任务。引擎只允许通过校验后的产物传递阶段信息，不共享旧 Agent 对话历史；Phase 1 → Phase 2 使用校验后的产物和冻结元数据切换，具体工作流见 phase-2.md。

## 开发环境运行

依赖沿用 Python 3.12、PostgreSQL、Redis、Celery、LangGraph、Pydantic、SQLAlchemy 和现有模型 Adapter。产物引擎依赖 PyYAML==6.0.4；本批 Dockerfile 追加 Git / CA。后续离线升级需要包含这些依赖的运行镜像。

仅在独立开发数据库使用：

```bash
cd backend
python -m venv .venv
.venv/bin/pip install -e '.[test]'
export AUDIT_DATABASE_URL='<开发 PostgreSQL SQLAlchemy URL>'
export AUDIT_STORAGE_ROOT='<开发上传目录>'
export CELERY_BROKER_URL='<开发 Redis URL>'
export AUDIT_SECURITY_AGENT_ENABLED=true
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8090
```

另一个终端使用相同环境变量启动独立任务的消费进程：

```bash
.venv/bin/celery -A app.security_agent.worker:celery worker -Q security-agent --concurrency=2 --beat \
  --schedule=/tmp/security-agent-development-beat.db --loglevel=INFO
```

新 Worker 使用独立 Celery 应用及 security-agent 队列，启动时不导入旧 app.worker 或 V1/V2 模块。Compose 的 agent-worker 直接启动当前独立 Worker，默认开启当前 Agent API。Compose 与应用覆盖文件均传递新开关，但当前**不要在用户服务器安装这批开发代码来替换完整审计流程**。

上传无需静态扫描：

```bash
curl -fsS http://127.0.0.1:8090/api/v1/security-agent/uploads \
  -F project_name=core-demo -F execution_mode=simulation \
  -F trace_enabled=true -F archive=@demo.zip
```

已有未扫描快照也可直接创建 Operation：

```text
POST /api/v1/security-agent/operations
{"snapshot_id":"<UUID>","execution_mode":"simulation"}
```

只在 HTTP 中创建任务、验证上传包并派发消息，不在请求中运行模型。Broker 故障时任务仍保存为 queued，响应 dispatched=false，可显式 recover 或由定时 sweep 恢复。

没有 Worker 时可以显式运行开发 CLI；按任务 execution_kind 执行，最晚停止在 Phase 2，不进入漏洞识别：

```bash
.venv/bin/python -m app.security_agent.cli <operation-id>
```

## 模型配置

保留现有 OpenAI 兼容配置：

```dotenv
AUDIT_LLM_PROVIDER=openai
AUDIT_LLM_BASE_URL=http://<内部模型服务>/v1
AUDIT_LLM_MODEL=<模型名称>
AUDIT_LLM_API_KEY=<自行填写>
AUDIT_LLM_TIMEOUT=30
AUDIT_LLM_MAX_OUTPUT_TOKENS=3000
AUDIT_SECURITY_AGENT_TOOL_PROTOCOL=native
```

内部模型不支持原生工具协议时，显式设置 `AUDIT_SECURITY_AGENT_TOOL_PROTOCOL=json_actions`。这不是自动探测；必须在内网验证相应协议。真实模型未配置时直接报错，不降级为 Mock。

JSON 动作示例：

```json
{"action":"tools","calls":[{"name":"list_repository_files","arguments":{"limit":20}}]}
```

最终动作使用 `{"action":"submit_artifacts","submission":{...}}`，submission 仍通过同一 Pydantic 契约。模型只能提出意图，没有执行任意代码的权限。

上下文使用 UTF-8 序列化字节数做保守准入，不宣称它等于模型实际 Token 数；输出有 max_tokens 限制。请求超时由现有 HTTP Adapter 控制，Celery 另有软/硬时限。Core 受控本地工具使用合作式 deadline 检查和固定输入/读取量上限，不是允许执行任意第三方阻塞函数的沙箱。

## 查询、控制和记录

- GET `/api/v1/security-agent/capabilities`
- GET `/api/v1/security-agent/operations/{id}`
- GET `/api/v1/security-agent/operations/{id}/events?after=0&limit=50`
- GET `/api/v1/security-agent/operations/{id}/trace?after=0&limit=20`
- GET `/api/v1/security-agent/operations/{id}/artifacts`
- GET `/api/v1/security-agent/operations/{id}/artifacts/{artifact_id}`
- GET `/api/v1/security-agent/operations/{id}/manifest`
- POST `/api/v1/security-agent/operations/{id}/control`：pause / resume / cancel
- POST `/api/v1/security-agent/operations/{id}/recover`

暂停停止后续派发；已经进行的只读步骤可以保存进度。取消会失效化租约，在途结果不能发布。暂停时间不计入 Session 的活动时间预算。重复投递发现活跃租约时直接退出，不立即重复入队。

开启对话记录后可查看真实请求消息、响应和工具结果，不承诺获取模型服务未返回的内部推理。关闭时不写入可查询的原始轨迹；恢复所需 Checkpoint 仍含阶段会话内容，按敏感运行数据管理。

## 迁移与重部署

累计新增独立数据表：

- security_agent_operations
- security_agent_work_items
- security_agent_events
- security_agent_artifacts
- security_agent_manifests

0013 建立前三张 Core 表；0014 增加后两张实际使用的产物表和 WorkItem.artifact_state；0015/0016 只增量增加 WorkItem.recon_state/threat_state，不清空现有业务数据。

新数据存在时拒绝破坏性降级。迁移同时预检旧 R4–R7 的数据保护，避免 SQLite 部分降级。用户已经允许清理本项目数据并重新部署，但本轮仅清理源码，没有执行用户数据库清理、Docker 全局操作或部署。完整新流程验收后再交付重部署包与本项目专用清理步骤。

## 分批实施

1. 架构检查：已完成并获批准。
2. Agent Core：已交付，历史验收见 core-acceptance.md。
3. Artifact Engine：前序已交付，历史验收见 artifact-engine-acceptance.md。
4. Phase 1：本批交付，受限声明收集、独立 LLM 子任务、Project Profile 和五个实际 Markdown 产物，详见 phase-1.md。
5. Phase 2：本批交付，共享威胁上下文、接口全覆盖评估、元数据证据、版本化模型和五个实际 Markdown 产物。
6. Phase 3：全量基础审计、五种主动调查、双向路径、静态控制核查和候选。
7. 综合验收：四文件 Controller → Service A–E 场景和五语言，包含真实内网模型。

每批测试后停止等待验收。本次不进入 Phase 3，也不实现未来 Phase 4–6、Challenge Review、False Positive Reflection、最终报告、PoC 或动态验证。

## 内网真实模型两阶段验收

Cloud 本轮没有内部模型凭据和可用连接，未运行真实内部模型验收。HTTP MockTransport 只验证协议和运行机制，不证明语义质量。

在能访问公司模型的开发环境填写上述环境变量后运行：

```bash
backend/.venv/bin/python scripts/test-security-agent-model.py --scope threat_surface --protocol native --report /tmp/security-agent-model-smoke.json
```

如使用 JSON 动作协议，将 native 改为 json_actions。脚本只在临时目录创建合成 ZIP 和独立 SQLite 数据库，不连接部署数据库、不创建静态扫描任务。必须观察真实模型的多轮工具交互、实际产物及 Checkpoint，成功状态为 phase_2_completed，但仍需人工核对语义质量。回执包含脱敏原始交互，权限 0600；实际 Markdown 保留到旁边独立目录。历史探针可显式选择 --scope core_probe 或 artifact_contract。实际项目可额外提供 --archive /path/to/project.zip。

这不是四文件漏洞识别验收；该真实语义验收在 Phase 3 实现后执行 A–E 正负用例。
