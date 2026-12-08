# 系统架构

平台采用模块化单体。API、扫描 Worker、Agent Worker 独立运行，共用 Python 包。PostgreSQL 保存业务状态，Redis 保存 Celery 队列。扫描 Worker 以只读方式挂载上传卷。

| 模块 | 职责及依赖 |
| --- | --- |
| FastAPI / schemas | HTTP、SSE、Pydantic 验证、统一响应，依赖存储和业务服务 |
| Storage | 分块保存 ZIP，以 UUID 命名，校验大小并原子发布 |
| Scan service | 创建项目、快照与任务，发布 Celery 消息，管理状态及审计记录 |
| Scanner Worker | 从 scanner 队列取任务，对 ZIP 进行有界读取，持久化发现、证据和事件 |
| Mock Scanner | 按后缀识别支持的语言，从显式演示标记生成发现 |
| Review service | 保存状态、备注和审核历史 |
| Dashboard | 聚合任务状态、发现类型、严重程度和每日任务量 |
| Vue / Nginx | 上传、任务、实时日志、发现、审核与统计 |
| Agent Worker | 独立 agent 队列，运行 LangGraph、LLM Adapter 和只读上下文工具 |

任务状态为 `queued → running → completed/failed`。发布失败时记录失败并保留任务。Worker 使用数据库行锁协调重复投递，发现和完成状态同事务提交。ZIP 只在 Worker 中按成员读取，路径仅作为证据标识。API 和 Worker 不运行上传内容。开发版默认仅在宿主机环回地址发布前端端口。

Project、RepositorySnapshot、ScanJob、Finding、FindingEvidence、FindingReview 和 AuditLog 支持 Phase 1。Phase 2 已加入 CodeFile 和 SecurityRule，Phase 3 已加入 CodeSymbol、CodeRelation 和 DataFlow，Phase 4 已加入 AgentRun、AgentAssessment 和 AgentEvent。Phase 5 已加入 Report、独立报告存储与 reports 队列。严重程度、置信度和审核状态分别保存。

## 分析与报告实体

| 实体 | 关系和字段 |
| --- | --- |
| CodeFile | 属于 RepositorySnapshot，记录相对路径、语言、内容摘要及索引状态 |
| CodeSymbol | 属于 CodeFile，记录符号名称、类型、签名和代码范围 |
| CodeRelation | 关联两个 CodeSymbol，记录调用或引用类型和出现位置 |
| SecurityRule | 记录规则标识、版本、适用语言、规则类别和默认严重程度 |
| Report | 属于 ScanJob，记录格式、生成状态、生成时间和存储引用 |

Verification Engine 的扩展边界在扫描和审核流程之外。后续适配器接收已确认发现的引用、经授权的隔离环境引用及范围约束，并返回结构化状态、证据引用和审计事件。Phase 6 增加授权提交、预置 Harness 用例调度与签名运行观测，默认关闭。

## Phase 2 代码分析模块

```mermaid
flowchart LR
    ZIP[仓库 ZIP] --> Repository[有界读取与文件索引]
    Repository --> AST[Tree-sitter 语法解析]
    Repository --> Workspace[私有临时源文件目录]
    Rules[本地安全规则] --> Semgrep[Semgrep CE 子进程]
    Workspace --> Semgrep
    Semgrep --> Normalize[Pydantic 结果归一化及位置验证]
    AST --> Files[CodeFile]
    Normalize --> Findings[Finding 与代码证据]
```

analysis.repository 负责语言与技术栈线索、文件摘要和安全写入。analysis.parsing 负责五种 Tree-sitter 语法。analysis.semgrep 负责有界外部调用和输出验证。analysis.rules 负责服务器规则元数据，analysis.schemas 定义统一结果。Worker 选择 Mock 或 StaticScanner，并在同事务中保存索引、发现和完成状态。审计日志记录工具请求、完成、失败和覆盖警告。

静态规则按 standards 与 discovery 独立选择，AI 适配器由独立 Agent 调查模块接入。Phase 2 的证据为文件位置和源代码片段。

[Phase 2 范围、限制与部署](phase2.md)

## Phase 3 上下文引擎

context.extraction 复用文件索引阶段的 AST，提取符号、引用与数据依赖中间表示。context.resolution 按语言、导入和作用域关联目标，保留动态与歧义状态。context.flow 使用有限轮次摘要传播生成 Source/Sink 依赖候选。context.persistence 将索引与扫描结果同事务提交。

context.service 从图关系选择代码范围，并读取上传快照校验摘要。按函数、调用及父作用域选择上下文后，按字节范围去重、裁剪和计量。context.api 提供查询与检索接口，供页面及 Agent Tools 使用。

[Phase 3 范围、API 和限制](phase3.md)

## Phase 4 AI 调查

API 在已完成的静态扫描上创建 AgentRun，Celery agent 队列由独立 Agent Worker 执行。LLM Adapter 隔离 Mock 与 OpenAI 兼容协议，LangGraph 编排模型、只读上下文工具与输出校验。Security Skills 来自本地版本化模块。AgentAssessment 独立保存模型判断和证据，人工审核状态保持独立；只有程序确认关联完整的数据流可以生成待审核 AI 发现。模型网络仅连接 Agent Worker，上传卷只读，运行日志记录工具与模型执行状态。[模型配置和部署](phase4.md)。

## Phase 5 报告与质量

```mermaid
flowchart LR
    API[报告 API] --> Queue[Celery reports 队列]
    Queue --> Snapshot[一致性数据快照]
    Snapshot --> Render[HTML PDF JSON SARIF 渲染]
    Render --> Storage[报告卷与 SHA256]
    Storage --> View[预览与下载 API]
```

reports.snapshot 在 PostgreSQL REPEATABLE READ 下读取扫描、发现、审核与 AI 结果。reports.render 和 reports.sarif 使用同一快照生成产物，reports.storage 完成目录级发布与下载校验。Scanner Worker 消费 reports 队列并拥有报告卷写权限，API 只读报告卷。Report 独立记录状态、筛选、快照摘要、产物摘要与质量指标。原始仓库只作为数据读取，报告不调用 LLM。

质量样本与回归脚本位于 quality 和 scripts，包含五语言规则正负例、跨文件依赖正例和覆盖赋值负例。企业误报率需要真实标注样本，人工已审核误报占比与合成样本指标分开呈现。[报告与质量验证说明](phase5.md)。

## Phase 6 隔离 Harness 验证

verification.config 读取管理员只读登记，按仓库 SHA256、用例、授权编号和有效期限定范围。verification.api 使用独立提交令牌和人工确认记录创建 VerificationRun；VerificationEvent 与 AuditLog 记录调度、拒收和终态。verification.worker 通过专用 verification 队列执行，并在前后重复检查授权、审核与取消状态。

SignedHarnessAdapter 仅请求登记的 RFC1918 IPv4 固定接口，使用双向 HMAC、nonce、时效和请求摘要验证回执。evidence 模块把运行事件绑定到程序索引的 Source/Sink 或固定断言，不接受服务端编造路径和行号。运行结论、模型判断和人工审核分别保存。取消中的环境执行槽在 Worker 应答前保留，防止在途请求重叠。

可选 verification-worker 复用当前运行镜像，使用只读应用、仓库和登记目录，无 Shell 工具、无 Docker Socket，凭据与 LLM Worker 分离。报告 snapshot 1.1 增加验证记录，旧报告文件保持不变。真实项目执行发生在用户自行维护的授权 Harness，附带 fixture 服务仅做内存字符串协议演示。[配置与协议](phase6.md)。
