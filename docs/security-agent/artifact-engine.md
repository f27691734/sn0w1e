# Artifact Engine：实际能力与边界

本批对应[任务书](full-rewrite-specification.md)第十九部分，以及第二十六部分第三批 Artifact Engine。此前 Core 验收见 [历史记录](core-acceptance.md)。

**本批实现文件产物契约执行器，不等于实现了信息收集、威胁建模或漏洞识别。** 当前 `execution_kind=artifact_contract`，通过后状态为 `artifacts_validated`，API 仍返回 `stage_completed=false`、`product_audit_performed=false`。产品可执行阶段列表仍为空。

## 实际执行流程

```mermaid
flowchart TD
    A[冻结快照、模型、Skill 与 YAML 契约] --> B[当前阶段独立模型会话]
    B --> C[Python 受限工具执行]
    C --> D[真实 Markdown 写入不可变修订]
    D --> B
    B --> E[模型提交完整路径清单]
    E --> F[格式、章节、元数据、引用与摘要校验]
    F -->|全部通过| G[生成完整 Manifest 和目录]
    G --> H[刷新数据库租约并原子提交]
    F -->|有失败且未满三次| I[锁定合格文件，仅允许修复失败项]
    I --> J[同 Operation、同 Session、原 Checkpoint 继续模型]
    J --> B
    F -->|三次修复后仍失败| K[保留产物、错误与 Checkpoint，暂停人工处理]
```

正常代码路径为 `orchestrator.execute → StageExecutor → ArtifactWorkspace → ArtifactWriter / ArtifactValidator → manifest.publish → fence → commit`。完成依据是程序核验结果，不是模型的完成声明。

## YAML 契约

任务书中的三个 YAML 已按原内容落盘于 `skills/repo-security-audit/contracts/phase-N-contract.yaml`，每阶段固定五个必需文件。

加载时：

- 使用 SafeLoader，拒绝重复键、Anchor、Alias、显式 Tag 和超限文档。
- 用 Pydantic 校验阶段、路径、必需章节和完成策略。
- 阶段只能加载自己的契约，禁止跨阶段和路径穿越。
- 契约摘要进入 Operation，并随 Skill 冻结；执行中改变时拒绝继续。

当前只开放 Phase 1 契约演示入口。Phase 2/3 的契约及只读隔离由引擎测试覆盖，没有对应产品审计工作流；没有 Phase 4–6 执行文件和产物。

## 模型写入与权限

新增工具：

- `get_artifact_contract`：读取本阶段契约、允许修复路径和授权上游 ID。
- `write_artifact`：真实写入 Markdown；每次工具参数及渲染后的章节片段分别不超过 48,000 UTF-8 字节，长文可使用 append。
- `read_artifact`：按字节窗口读取本阶段修订和错误。
- `read_upstream_artifact`：按字节窗口只读授权、完整校验过的上游产物。

模型只提交正文。Snapshot、Operation、Session、模型版本、模拟标志、Attempt ID、时间和 Artifact ID 均由 Python 写入 YAML 头并核验。

写入只接受当前契约中的精确逻辑路径；不能写源代码、其他阶段、任意文件或修改 YAML 头。append 必须提供当前 content_hash，拒绝丢失更新。通过校验的文件只读；修复时合格文件的 ID、正文和摘要保持不变。旧修订保留。

## 文件实际位置

默认使用已有 reports 持久化位置，子目录为：

```text
AUDIT_REPORT_ROOT/security-agent-artifacts/
└── <operation-id>/
    ├── revisions/<artifact-id>/stages/phase-1/<contract-file>.md
    └── manifests/<manifest-id>/
        ├── manifest.json
        └── stages/phase-1/<contract-file>.md
```

也可显式配置 `AUDIT_SECURITY_AGENT_ARTIFACT_ROOT`。容器默认 `/data/reports/security-agent-artifacts`；API 只读，独立 Worker 使用已有 reports 卷写入。每个文件限制 1 MiB，完整阶段限制 8 MiB，单 Operation 修订历史限制 32 MiB。

采用 UUID 隔离的不可变修订，防路径穿越、符号链接和覆盖。Manifest 的真实目录包含完整契约路径，不是只在数据库中保存文件名。

## 校验内容

- 真实文件存在，UTF-8、大小和 SHA256 一致。
- 程序元数据与当前快照、Operation、Session、阶段、模型和模拟标志一致。
- 必需二级章节在实际 Markdown 中存在；代码围栏和 HTML 注释中的标题不计数。
- 拒绝空文件、仅表头/分隔行的空表、空字段、TODO/TBD 和模板占位符。
- 引用必须使用已交付的程序来源，拒绝未知 ID、错误作用域和未交付引用。
- 常见代码路径必须来自已引用来源；代码行号必须有程序核验的位置依据，元数据不能冒充代码证据。
- 完整 Manifest 包含所有必需路径、各文件 ID/摘要、快照、模型版本、Attempt ID、时间和校验状态。

**这些是格式、来源和完整性校验，不是对所有自然语言事实或漏洞结论的语义认证。** 产品 Phase 1–3 仍需实现各自结构化业务 Schema、真实调查和证据约束；当前契约演示产物不能被当作真实项目审计结果。

## 来源和上游引用

使用三类 URI：

```markdown
[程序元数据](source://<UUID>)
[授权上游文件](artifact://<UUID>)
[代码证据](evidence://<UUID>)
```

`source://` 收据由 Python 元数据工具签发，记录 Snapshot 摘要、工具版本、数据摘要和采集时间。它证明元数据来源，不证明函数行为。只有实际交付给模型的收据才可引用。

`artifact://` 必须属于同一 Operation/快照、早于当前阶段、模拟标志一致的完整 Manifest。不能读取上游草稿或仅部分通过的文件，不能写入上游。

长文分页读取会记录真实交付的字节区间，处理 UTF-8 边界、重复区间和缺口。全部字节交付后才计为已读；超出上下文而被省略的结果不增加读取进度。Phase 2/3 契约要求的上游文件必须全部读取。

`evidence://` 默认拒绝。引擎留有程序证据核验边界，当前尚未接入完整 Evidence Store，不能把元数据收据当作漏洞证据。

## 修复与失败

初次失败后最多三轮修复。保持同一 Operation、Session、原模型会话和 Checkpoint，不重做上游阶段，不重置模型/工具预算。

每轮将结构化错误返回同一模型会话；合格文件锁定，失败文件可以新增修订。再次提交完整阶段路径清单。

三轮后仍失败，或者修复中预算耗尽：保存产物及错误，标记 `artifact_contract_failed` 并暂停。普通 resume 不会重置修复上限，必须人工处理。没有自动重启整个审计或无限修复。

文件、产物记录、来源披露进度、图 Checkpoint 和事件只在当前租约有效时共同提交。刷新 ORM 中已有对象后核对 owner/generation，避免旧会话缓存绕过租约。失去租约或取消时回滚本步骤的数据库修改并删除本步骤未提交文件；保留此前已提交修订。

## 接口和开发运行

沿用独立上传与 Operation API，默认 `execution_kind=artifact_contract`。需要只验证历史 Core 循环时可显式传 `core_probe`。

新增只读接口：

- GET `/api/v1/security-agent/operations/{id}/artifacts?limit=50&after=<UUID>`：所有修订及 draft / invalid / validated、错误、摘要。
- GET `/api/v1/security-agent/operations/{id}/artifacts/{artifact_id}`：核验后返回实际 Markdown。
- GET `/api/v1/security-agent/operations/{id}/manifest`：完整核验后的 Manifest；没有完整产物时返回 409。

响应均 no-store，拒绝跨 Operation ID。详情接口增加修复次数、结构化错误及 artifact_contract_validated。前端主体没有改写。

运行方式见[开发说明](README.md)。本批增加显式 `PyYAML==6.0.4` 依赖和迁移 `0014`；仅在开发数据库迁移。本轮不部署用户服务器。

## 内网真实模型验证

填入现有 OpenAI 兼容模型环境变量后执行：

```bash
backend/.venv/bin/python scripts/test-security-agent-model.py \
  --scope artifact_contract --protocol native \
  --report /tmp/security-agent-artifacts-receipt.json
```

不支持原生工具时显式改为 `--protocol json_actions`。脚本使用临时合成 ZIP、独立 SQLite，保留脱敏回执及实际 Markdown 修订，不连接业务数据库。成功只表示模型能完成产物契约闭环；不表示发现漏洞。

Cloud 未配置可用内部模型连接和凭据，真实内部模型验收尚未执行。四文件 A–E 与五语言漏洞识别验收仍属于后续 Phase 3，不能用本批协议夹具替代。
