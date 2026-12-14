# Phase 1：信息收集

Phase 1 只收集声明性信息，由 LLM 研判项目画像。五份产物和结构化结果通过校验后，编排器根据任务的 `execution_kind` 决定是否自动继续。

## 任务范围与阶段衔接

| 任务范围 | 通过各阶段校验后自动执行到 | 默认使用此范围的入口 |
| --- | --- | --- |
| `information_collection` | Phase 1 信息收集 | 已有快照创建任务 |
| `threat_surface` | Phase 2 威胁面分析 | 需要显式指定 |
| `full_audit` | Phase 3 代码调查 | 上传 ZIP |

上传表单使用 `execution_scope`，后端将它保存为 `execution_kind`。已有快照创建任务时直接使用 `execution_kind`。阶段推进逻辑见 [advance_pipeline()](../../backend/app/security_agent/phase2/transition.py)。

各阶段计划和验收记录描述当时的开发范围。后续开发以当前任务明确的范围、验收要求和停止条件为准。保留原任务书规定的安全边界、产物契约和人工审核权限。

## 实际流程

```mermaid
flowchart TD
    Upload[新上传或已有快照 无静态扫描前置] --> Prepare[程序核验快照 完整资产与声明目录]
    Prepare --> Commit[先持久化元数据目录和任务清单]
    Commit --> Tasks[按元数据字节数拆分 独立模型会话]
    Tasks --> Meta[受限工具 分页交付声明元数据]
    Meta --> Observations[LLM输出结构化观察 事实推断未知]
    Observations --> Main[主模型读取全部已校验任务结果]
    Main --> Profile[统一 Project Profile]
    Profile --> Writer[四份模型撰写Markdown和完整程序资产表]
    Writer --> Gate[Profile 任务 资产 契约 Manifest联合校验]
    Gate -->|校验通过| Done[phase_1_completed]
    Done -->|information_collection| EndPhase[本次任务完成]
    Done -->|threat_surface 或 full_audit| NextPhase[进入 Phase 2]
    Tasks -->|单任务失败| Other[其余任务继续 最终暂停等待人工重试]
```

正常代码路径：`orchestrator.execute → ReconWorkspace.prepare → ReconGateway.collect`；后续投递通过 `StageExecutor` 执行独立子任务，使用 `ReconObservations` 校验输出；主会话通过 `submit_project_profile` 保存 `ProjectProfile`，最后复用 `ArtifactWorkspace.validate_submission` 校验实际五份文件。

## 读取边界

受限解析器内部需要读取字节并做语法解析。**它不提取或返回普通函数体、任意源代码片段、调用关系或数据流。** Python 只访问声明、装饰器和入口注册；Java / C / C++ / Go 复用现有 Tree-sitter 语法解析器并使用独立字段投影，禁止复用旧 Agent 的候选选择或调查业务逻辑。

Go 路由/监听注册可能出现在初始化函数内；解析器只提取白名单注册名、字面量地址/路径及具名处理器，不提取周围语句或回调函数体。匿名处理器、动态绑定与无法确认的挂载保持 unknown / candidate，不据此确认外部可达。

模型工具没有 `read_function_body`、`get_callers`、`get_callees`、`get_dataflow`、Shell 或公网执行入口。未知工具由 Python 拒绝。子任务无法写产物；主会话无法修改程序资产表或普通源文件。

## 信息来源

- 全量资产：稳定 File ID、路径、语言依据、大小、完整 SHA256、组件 ID、类别和处理状态；Git、第三方、生成代码、非支持语言和二进制也保留记录。
- 语言：Python、Java、C、C++、Go；扩展名依据明确，无法确定时保留未知。
- 依赖/构建：requirements、pyproject、Maven、Gradle、Go modules、package.json、CMake、Make、Meson 等的受限声明。不会运行构建脚本或执行 DSL。
- 接口：Python 装饰器和 Django 路由、Spring/JAX-RS 注解、WebSocket/消息监听、Go HTTP 与 Unix Socket 声明、C/C++/Java/Go 导出符号、Python 模块可见名称、CLI、proto/GraphQL/IDL 声明。记录真实来源和首个接收函数；无法静态确定处理器时写 unknown。
- 部署：Docker、Compose、Kubernetes YAML、properties、env、监听配置等的白名单字段。凭据值脱敏，不返回 RUN、嵌入脚本或任意命令正文。

解析器是声明收集器，不能完整理解所有框架版本、复合注解、宏展开、插件注册或运行期生成的接口。候选导出符号也不等于已确认攻击入口。这些限制必须作为未知项保留；没有识别到不能推导成不存在。

## Git Intelligence

Git 是元数据收集的轻量子模块，没有独立 Git Agent。只使用快照中的本地 `.git`。

- 枚举全部本地可用 Commit 对象，包含分支、标签、HEAD、reflog 以及不可达 Commit。
- 采集提交消息、作者和时间、父提交、真实变更路径/状态及高频文件。
- 对依赖和部署等白名单配置，比较实际旧/新声明字段；不返回普通业务代码 patch。
- 提交消息是开发意图线索，变更路径/配置是变更依据；不能证明某个安全修复已经生效。
- 不复制仓库 config、hooks、replace refs 或对象 alternates；在临时目录使用固定 Git 配置，禁用网络协议、懒加载、外部 diff、textconv、hooks、fsmonitor 和自动 GC。
- Git 子进程限制 CPU、内存、输出、文件描述符和时间；无 `.git`、浅历史、部分克隆、不支持的工作树指针和失败都有明确记录。

当前资源上限为单轮 Git 采集 60 秒、累计输出 8 MiB、最多 20000 个 Commit，适用于当前 ZIP 上限。达到限制会记录 incomplete，不能通过阶段完成门禁；不以固定 Top N 冒充完整历史。SHA-256 Git 对象仓库尚未支持；普通文件 SHA256 校验不受影响。

## 分批与持久化

使用现有 WorkItem 增加 `recon_state`，不新建业务表。完整规范化元数据保存到 reports 卷中不可变 JSON 文件，数据库保存 UUID / SHA256 / 大小，读取时再次验证。

子任务按序列化元数据大小拆分，默认目标不超过约 6000 字节；有稳定 Task ID、独立 Session ID、状态、错误、模型次数和结构化结果。只有实际交付到该子任务上下文的全部元数据都已读完，才能接受结果。主会话只读结构化结果和程序来源，不继承子任务对话。

原生 LangGraph Checkpoint 保存正在进行的会话。暂停后可继续；新 Worker 从相同快照/任务/会话恢复。单任务失败不影响其他任务，全部可继续的任务处理完后暂停，不能把失败当成未知而宣称完成。人工显式重试只重建指定失败子任务会话，保留其他完成任务、原事件和累计预算，并要求新会话重新读取该任务元数据。

预处理先单独提交，下一次任务投递才调用模型。普通声明解析默认 60 秒，可通过 Operation policy.recon_metadata_seconds 在 10–120 秒内配置；达到时间限制仍保留所有资产和逐文件原因，但不能通过阶段完成门禁。普通语法不支持或语法错误作为明确未知记录，不假装解析成功。

任务受模型调用次数、会话轮数、工具调用、上下文、输出、活动时间和修复次数限制。默认预算因入口而异。

| 入口 | 全局模型尝试上限 | 单会话轮数上限 | 序列化上下文上限 |
| --- | ---: | ---: | ---: |
| [上传 ZIP](../../backend/app/security_agent/api.py) | 4096 | 128 | 128000 字节 |
| [已有快照创建任务](../../backend/app/security_agent/core/state.py) | 192 | 48 | 96000 字节 |

实际限制以任务保存的 `request.policy` 为准。上下文字节数与模型 Token 数计量方式不同。超大仓库或极长历史可能先耗尽预算，必须显示暂停或失败状态及实际缺口。100 个 Java 文件的回归结果不能外推到任意规模或所有框架。

## Project Profile 和五份文件

统一结构包括项目/快照/Operation 标识、语言、项目类型、框架、构建系统、运行类型、组件职责、声明依赖、历史线索、事实、推断、未知项。每项判断有 observed / inferred / unknown；confidence 为可选模型估计，未给出则为 null，不冒充校准分数。

组件边界由程序分配，所有组件都必须进入 Profile。组件职责只能是推断或未知；仅凭目录名不能写成已证实职责。推断需要相关声明来源，声明依赖必须在程序目录中存在。语言集合必须匹配实际资产清单。Schema 不接受 Finding、CVSS 或人工审核状态字段。

模型撰写以下四份文档：

- project-profile.md
- component-map.md
- interface-inventory.md
- git-history-summary.md

file-inventory.md 由模型调用受限的 `append_file_inventory` 分页生成：程序保证逐文件 ID、路径、类别和完整摘要，模型不能修改或省略资产。它是完整信息收集清单，不是“所有文件已完成安全审计”的 Coverage Ledger。

正文使用简体中文，固定二级章节遵守任务书契约。程序元数据、源引用、不可变修订、局部修复和 Manifest 沿用已验收引擎。只有五文件真实存在、全部子任务通过、Profile 合法、资产无遗漏且资源限制未造成缺口时，才进入 `phase_1_completed`。模拟结果保留 simulation=true；不表示真实 LLM 语义验收通过。

## API 与开发运行

两个入口都无需预先创建静态扫描任务。开发探针 `core_probe` 和 `artifact_contract` 需通过已有快照接口显式指定。

按[开发运行说明](README.md)启动数据库、API 和独立 Worker，迁移到当前 `alembic upgrade head`。以下上传示例显式限定在信息收集阶段。

```bash
curl -fsS http://127.0.0.1:8090/api/v1/security-agent/uploads \
  -F project_name=phase1-demo -F execution_mode=model \
  -F execution_scope=information_collection \
  -F trace_enabled=true -F archive=@project.zip
```

新增只读接口，均 no-store：

- `/api/v1/security-agent/operations/{id}/phase-1`：画像、摘要、历史状态。
- `/api/v1/security-agent/operations/{id}/phase-1/tasks?cursor=0&limit=20`：任务、错误与结构化观察。
- `/api/v1/security-agent/operations/{id}/phase-1/files?cursor=0&limit=50`：完整资产分页。

原有 events、trace、artifacts、manifest 接口继续可用。指定失败任务重试为 POST `.../phase-1/tasks/{task_id}/retry`；必须是因子任务失败而暂停的 Operation，不重置预算。资源或契约失败不能通过普通 resume 绕过。

## 内网真实模型验收

本轮 Cloud 没有可用内部模型凭据/连接，真实模型语义验收尚未执行。协议夹具和 Mock 不能替代它。

在能访问公司模型的**开发环境**设置已有 OpenAI 兼容环境变量后执行：

```bash
backend/.venv/bin/python scripts/test-security-agent-model.py \
  --scope information_collection --protocol native \
  --archive /path/to/test-project.zip \
  --report /tmp/security-agent-phase1-receipt.json
```

不支持原生工具时显式改为 json_actions。脚本只使用临时 SQLite/上传目录，不连接业务数据库；保留实际 Markdown 修订、Profile、子任务结果及脱敏交互回执。省略 archive 时使用合成项目。

人工验收时，核对模型是否参与子任务研判和主汇总，事实、推断和未知项是否区分清楚，引用是否可定位，清单是否覆盖全部资产，正文是否排除了普通函数体和虚构漏洞。上述 `--scope information_collection` 用例成功时应停在 `phase_1_completed`。四文件 A–E 用例的漏洞发现质量需在 Phase 3 单独验收。
