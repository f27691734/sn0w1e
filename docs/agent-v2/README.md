# AI Security Agent V2：开发入口

当前累计实现 R0–R7。R4–R7 的实际流程、文件、限制与接口见[架构与实现](r4-r7.md)，安装与回退见[累计本地升级教程](local-upgrade-r7.md)，测试结果见[验收报告](r4-r7-acceptance.md)。[本地部署状态](local-deployment-status.md)记录用户尚未部署 R0–R3，本轮也没有部署。默认入口继续是 V1，V2 显式配置启用。

以下保留历史 R0 契约与模拟流程说明。R1–R7 使用独立阶段流程，不调用 R0 模拟图。R4–R7 已实现多轮专业调查与原生持久化 Checkpoint；历史 R0 的阶段限制仅适用于 R0 模拟入口。

## 边界与当前能力

V2 核心独立实现，不导入 V1 Investigation、RepositoryTools、AgentState、Prompt 或业务服务。V1 文件、接口、默认入口和前端均保留。R0 仅交付可运行的契约模拟，不是安全审计版本。

R0 模拟流程：

```mermaid
flowchart LR
    API[默认关闭的 V2 API] --> Queue[创建 queued 模拟运行]
    CLI[本地显式 CLI] --> Graph[独立 R0 LangGraph]
    Queue --> CLI
    Graph --> Bind[程序证据绑定]
    Bind --> Mock[模拟契约输出]
    Mock --> Validate[结构与证据校验]
    Validate --> Store[保存结果 / 事件]
```

R0 流程不执行 Recon、Git、Threat Model、覆盖调度、漏洞调查、复核、CVSS、发布或恢复。当前没有自动派发或新的 Celery Worker。CLI 根据运行阶段执行 R0 模拟或 R1 元数据批次，不连接配置中的内部模型。

## R0 文件职责

| 文件 | 职责 |
| --- | --- |
| contracts.py | 1.0 契约、阶段输出、证据、事件、R0 输入和 Gateway 边界对象 |
| state.py | 独立状态、允许的转换、全量校验更新；终态不能再次启动 |
| orchestrator.py | bind_program_evidence → simulate_contract → validate_contract |
| gateways/ports.py | 结构化接口；Context/Scanner/Publication/Report/Checkpoint 仅定义契约，未绑定 |
| gateways/repository.py | 经审查的 SourceReader 封装与 ZIP 摘要校验 |
| gateways/model.py | 复用 LLMAdapter 协议和 ModelMessage，使用全新 V2 Mock |
| evidence.py | 只从 Gateway 生成证据、同运行去重、引用及内容复核 |
| events.py | 结构化事件，不保存异常原文、配置或模型凭据 |
| service.py | 独立运行创建、状态与事务管理 |
| api.py / cli.py | 新原生接口、显式本地模拟命令 |
| models.py | 三张实际使用的独立表 |

R0 中没有使用 V1 AgentRun 作运行根，没有 candidate_id 映射层。原有业务 API 不改变语义。

## 底层 Gateway 审查

| 能力 | 审查结果与处理 |
| --- | --- |
| SourceReader.read | 已有 ZIP 成员检查、2 MiB 限制和文件 SHA256 校验；直接复用 |
| RepositorySnapshot | SourceReader 不核对整个 ZIP 摘要；Gateway 额外核对 ZIP 大小和 SHA256 |
| 代码证据范围 | 使用现有读取能力后按 LF 定位字节窗口；最多 32 行、16000 字节；UTF-8、范围和摘要均校验；保留原始空白 |
| LLMAdapter | 复用协议，不调用候选模式的旧 Mock；V2 Mock 仅返回结构化模拟结果 |
| Context Engine | 已有调用方向和快照边界；R0 仅定义接口，不开放读取调用链的工具 |
| Finding / 人工审核 | R0 不绑定发布 Gateway，不访问 Finding 或 FindingReview；发布契约没有 status 或 close 操作 |
| 报告 | R0 不调用依赖 V1 的快照或任务流程；后续只复用经审查的存储、渲染 |

模型输出只允许引用已交付的证据 ID，不接受路径、行号、代码片段、摘要或任意 Finding 字段。程序证据真实不等于漏洞成立；R0 不产生漏洞结论。

## 状态、事件与存储

允许的转换：

```text
queued → running / cancelled / failed
running → completed / paused / incomplete / failed / cancelled
paused → running / cancelled / failed
completed / incomplete / failed / cancelled → 无后续转换
```

R0 执行器仅支持 queued → running → completed/failed。paused 等状态只是后续阶段共用的契约，不提供恢复入口。

completed 表示 R0 契约模拟完成。输出始终含 simulation=true、analysis_performed=false；不能计入真实审计或覆盖率。

事件包括创建、状态转换、Gateway 请求/返回/失败、输出校验和运行失败；包含 run_id、trace_id、operation_id、阶段、版本和模拟标识。失败只记录稳定错误码。事件接口分页读取。

迁移 0008 只增加：

- agent_v2_runs：独立运行与结构化状态。
- agent_v2_evidence：程序证据与运行归属。
- agent_v2_events：结构化执行事件。

不修改旧表，不回填虚假的 V2 数据。不创建后续 Profile、Threat Model、Coverage 或 Checkpoint 表。

AuditRun.state 是业务状态记录，**不是 LangGraph Checkpoint**。历史 R0 一次本地模拟由调用者事务包围；进程中断时不承诺恢复。当前 R7 专业流程另通过 AuditTask.checkpoint 中的 TaskGraphSaver 保存原生图状态、pending writes 和下一节点，并由任务租约与 fencing 保护提交；见当前架构说明。

## 本地开发体验

仅在开发副本中使用；本次没有执行生产部署。沿用项目 Python 3.12、PostgreSQL/SQLite 与现有依赖，不新增运行依赖。

```bash
cd backend
export AUDIT_DATABASE_URL=sqlite:////tmp/agent-v2-r0-local.db
export AUDIT_STORAGE_ROOT=/tmp/agent-v2-r0-uploads
export AUDIT_AGENT_V2_ENABLED=true
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8090
```

使用已有上传接口在这个开发数据库创建代码快照。snapshot_id 可从开发数据库的 repository_snapshots 表读取；证据选取可从 code_files 表读取 file_id。R0 不改变旧扫描响应以暴露新字段。

创建不读取代码的模拟运行：

```text
POST /api/v1/agent-v2/runs
{"snapshot_id":"<开发快照 UUID>"}
```

也可以显式选择程序证据，验证证据契约；这不是 Recon 或代码审计：

```json
{
  "schema_version": "1.0",
  "snapshot_id": "<开发快照 UUID>",
  "execution_mode": "simulation",
  "evidence_requests": [
    {"file_id": "<同一快照内文件 UUID>", "line": 1, "end_line": 2}
  ]
}
```

创建返回 201 和 queued，不自动执行。另一个读取相同开发环境变量的终端执行：

```bash
.venv/bin/python -m app.agent_v2.cli <运行 UUID>
```

查询接口：

- GET /api/v1/agent-v2/capabilities
- GET /api/v1/agent-v2/runs/{id}
- GET /api/v1/agent-v2/runs/{id}/events?after=0&limit=100
- GET /api/v1/agent-v2/runs/{id}/evidence

不设置 AUDIT_AGENT_V2_ENABLED=true 时，上述入口均返回 503；V1 原有入口不受影响。该开关只是开发功能开关，不替代认证。R0 不应开放为生产审计服务。

## 验证命令

```bash
cd backend
.venv/bin/python -m pytest tests/agent_v2 -q
.venv/bin/python ../scripts/check-agent-v2-boundaries.py
.venv/bin/python -m pytest -q
```

迁移测试默认使用临时 SQLite；如提供 AUDIT_V2_TEST_DATABASE_URL，还会在指定的**空白、一次性 PostgreSQL 测试数据库**验证迁移。测试拒绝已有表的数据库，不能设置为业务数据库。

```bash
AUDIT_V2_TEST_DATABASE_URL='<一次性 PostgreSQL SQLAlchemy URL>' \
  .venv/bin/python -m pytest tests/agent_v2/test_migration.py -q
```

[实施计划](implementation-plan.md) · [R0 验收报告](r0-acceptance.md)
