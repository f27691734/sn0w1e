# Phase 2：威胁面分析

范围严格遵循 [完整重写规范](full-rewrite-specification.md) 的 Phase 2；不执行 Phase 3 函数调查、不确认漏洞。实现计划见 [phase-2-plan.md](phase-2-plan.md)。

## 实际执行流程

```mermaid
flowchart TD
    P1[Phase 1 五份已验证产物 + 冻结目录与画像] --> Admission[校验 Manifest / 快照 / 画像，创建全新阶段 Session]
    Admission --> Input[只读 ThreatGateway，生成可校验元数据 Evidence]
    Input --> Main[主 LLM 会话完整读取五份上游产物]
    Main --> Shared[LLM 建立并冻结共享 ThreatContext]
    Shared --> Tasks[按声明大小及数量分批；独立 Session 逐接口评估]
    Tasks --> Good[成功结果及 Evidence 持久化]
    Tasks --> Bad[失败保留；继续其他批次；最终阻塞完成]
    Bad --> Retry[人工指定失败任务重试，新 Session，不重置预算]
    Retry --> Tasks
    Good --> Resume[恢复原主会话，分页读取全部评估与场景]
    Resume --> Model[程序检查关联与接口全覆盖，发布不可变 JSON 模型]
    Model --> Files[LLM 真实工具写入五份中文 Markdown]
    Files --> Gate[YAML 契约 + Evidence + 完整上游读取校验]
    Gate --> Done[phase_2_completed / 显式两阶段范围停止]
    Gate --> Repair[同主会话最多三次修复，合格文件只读]
    Repair --> Files
```

`core/orchestrator.execute()` 统一负责租约、取消隔离和事务；`phase2/execution.turn()` 负责当前阶段的主会话与子任务切换；`StageExecutor` 为每个会话创建独立 LangGraph 循环。阶段之间不复制模型对话。主会话与接口子任务各有检查点，任务提交必须通过 `SurfaceBatchResult` 校验。

新上传当前默认 `execution_kind=full_audit`，在 Phase 1 提交成功后进入 Phase 2，并在合格后继续 Phase 3。显式 `threat_surface` 仍在第二阶段结束。切换使用独立事务；Worker sweep 可恢复切换间隙中断。已有显式 `information_collection` 请求仍停止在 Phase 1，可使用下述接口继续。不重新运行旧信息收集，不依赖静态候选，不调用 V1/V2。

## 输入、研判与证据

`gateways/threat_gateway.ThreatGateway.collect()` 只读取 Phase 1 校验后的 Manifest、Profile、缓存和来源收据。它没有 Repository/SourceReader、AST 或调用图端口。缓存及上游文件校验失败会阻止执行。Phase 1 的画像推断仍标记为推断，不会转换成观测事实。

LLM 负责攻击者/权限、可控输入、信任边界、声明级敏感操作、安全控制地图和场景假设的研判。工具提供元数据，不用规则结果冒充模型分析，也不预设所有项目都是 Web。

所有已收集接口按程序 ID 进入评估任务；每个接口必须提交 `SurfaceAssessment`，包括范围理由、输入分类、数据形态、入口约束、控制关联和风险优先级。低风险、范围不确定或无静态候选都不能成为跳过接口的理由。未收集到接口时必须明确记录未知项，不能编造 Web 入口。

结构化内容在 `phase2/contracts.py`：

- `ThreatContext`：攻击者、边界、敏感操作、声明控制与未知项。
- `SurfaceBatchResult`：每个接口的输入/信任等级/约束/优先级和待调查场景。
- `ThreatScenario`：攻击者 → 接口 → 可控输入 → 边界 → 组件 → 敏感操作 → 潜在影响，保留权限、控制、前提、假设与未知项。
- `PublishedThreatModel`：版本、快照、输入摘要、完整接口评估、场景、共享上下文、证据和程序分配的实体 UUID。

模型提供局部可读 key；程序根据上下文版本和 key 分配实体 UUID。接口、组件、Evidence、源路径、文件哈希和声明行号均来自程序，不能由模型自行创建。`evidence.MetadataEvidenceStore` 检查同 Operation、同快照、内容摘要、确定性 ID 和实际交付权限。截断或未交付的结果不能作为已读依据。

Evidence 的验证范围始终是 `snapshot_metadata_only`。它证明声明或上游研判的来源，不证明函数行为、调用关系、敏感操作可达或漏洞存在。安全控制只允许 `declared / registered / unknown / not_identified`，`effectiveness_verified` 固定为 false；敏感操作 `reachability=not_investigated`；场景 `status=hypothesis`；漏洞确认字段固定为 false。自然语言语义仍需真实模型与人工验收。

## 产物与存储

模型通过真实 `write_artifact` 工具写入以下五份文件，二级章节保持 YAML 中的固定英文标题，正文要求简体中文：

1. `stages/phase-2/attacker-profiles.md`
2. `stages/phase-2/trust-boundary-map.md`
3. `stages/phase-2/attack-surface-map.md`
4. `stages/phase-2/security-control-map.md`
5. `stages/phase-2/threat-scenarios.md`

每份文件必须同时引用已交付 `evidence://UUID` 和完整读取的 `artifact://UUID`。五份上游文件必须分页读完；只读摘要、部分页或被上下文截断均不算完成读取。契约失败不会宣布完成，三次修复耗尽后暂停并保留错误与合格产物。

存储根目录由 `AUDIT_SECURITY_AGENT_ARTIFACT_ROOT` 决定，Compose 默认 `/data/reports/security-agent-artifacts`：

- `<operation>/phase2-input/<uuid>.json`：只读输入、接口、元数据 Evidence，SHA256 校验。
- `<operation>/threat-model/<uuid>.json`：发布后的版本化结构化模型，SHA256 校验。
- Markdown 修订和 Manifest 继续使用既有 ArtifactStore，不能直接覆盖已验证文件。

数据库仍为原来的五张 Security Agent 表。增量迁移 `0016` 只增加实际使用的 `WorkItem.threat_state` JSON 字段；保留已有 Profile、检查点、模型身份、人工审核和 Finding。存在审计数据时拒绝破坏性降级。

## API 与开发验收

同一 Operation 下：

| 方法 | 路径后缀 | 用途 |
| --- | --- | --- |
| POST | `/phase-2` | 从已完成 Phase 1 开始，重复请求不新建会话 |
| GET | `/phase-2` | 上下文版本、已发布模型、接口数与完成状态 |
| GET | `/phase-2/tasks?cursor=0&limit=20` | 分页查看任务结果、错误和尝试次数 |
| POST | `/phase-2/tasks/{task_id}/retry` | 仅重试失败任务，保留其他结果与累计预算 |
| GET | `/phase-2/evidence/{evidence_id}` | 查看同一 Operation 的真实元数据证据 |
| GET | `/manifest?phase=1` 或 `phase=2` | 分别验证两阶段完整产物 |

以上路径前缀均为 `/api/v1/security-agent/operations/{id}`。原 Phase 1 查询、产物、事件、对话、暂停、恢复、取消接口仍可使用。前端新建任务显示两阶段流程；历史 Phase 1 完成页提供继续按钮，Phase 2 提供模型和任务/重试入口。

任务失败会使阶段停在 `paused/threat_tasks_incomplete`，不能通过普通 resume 跳过。任务重试生成新的独立会话；总调用预算、已完成任务、事件、主会话和冻结上下文不清零。预算耗尽或上下文超限明确失败/暂停，不宣称完成，不能无限自动增加预算。当前阶段逐批调度，未承诺任意规模仓库无预算限制或并行接口分析。

内网模型配置沿用既有 OpenAI Adapter，不新增 SDK 依赖。在可访问模型的开发环境执行：

```bash
backend/.venv/bin/python scripts/test-security-agent-model.py \
  --scope threat_surface --protocol native \
  --archive /path/to/project.zip --report /tmp/phase2-model-smoke.json
```

仅使用临时数据库，不连接部署数据库。成功状态应为 `phase_2_completed`；回执与产物权限为 0600。模型对话需要在任务创建时显式开启。协议可改为 `json_actions`。内网模型的实际攻击者/边界/控制/场景研判质量必须人工评估，模拟测试不能替代该验收。Phase 2 的独立模型验收不进入 Phase 3；完整三阶段及 A–E 验收见 phase-3.md。没有执行生产部署。
