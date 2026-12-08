# Phase 4 AI Agent 与 OpenAI 兼容模型

新增 LangGraph 调查流程、LLM Adapter、只读 Agent Tools、本地 Security Skills、模型输出与证据校验、异步审计任务及页面展示。模型地址、模型名和 API Key 由部署环境提供，默认使用 Mock。

## 内网首次升级

本阶段增加 langgraph 1.2.25 和 httpx 0.28.1 直接依赖，需要导入一次配套运行镜像。运行升级包已包含应用包；后续依赖不变的业务更新继续使用小应用包。内网服务器不需要安装 Python、Node.js 或联网下载依赖。

在可联网电脑下载对应 Release 的 ai-security-audit-runtime-amd64.tar.gz 和同名 .sha256 文件，传入已有离线部署目录。适用于 Linux x86_64、Docker 和包内 Compose v2.24.7。升级前备份 PostgreSQL 与上传卷，等待扫描和 AI 审计任务结束。

```bash
cd /data_disk/w00918904/sn0w1e/ai-security-audit-offline
sha256sum -c ai-security-audit-runtime-amd64.tar.gz.sha256
mkdir phase4-upgrade
tar -xzf ai-security-audit-runtime-amd64.tar.gz -C phase4-upgrade
bash phase4-upgrade/runtime-update/install.sh "$PWD"
./manage.sh ps
```

安装器导入后端运行镜像、替换应用包并重启应用服务。API 执行 Alembic 0004，新增 agent_runs、agent_assessments 和 agent_events。保留任务、发现、审核、上传卷和 .env，沿用 compose.expose.yaml 的端口配置。默认通过原有 *:8089 访问。单独安装应用包遇到依赖不匹配提示时，改用运行升级包。

## 填写内部模型配置

编辑**离线部署目录现有的 .env**，保留 PostgreSQL 密码和端口，添加或修改下列字段。不要替换整份文件。

```dotenv
AUDIT_LLM_PROVIDER=openai
AUDIT_LLM_BASE_URL=http://模型服务的内网IP:端口/v1
AUDIT_LLM_MODEL=实际模型名称
AUDIT_LLM_API_KEY='实际API Key'
AUDIT_LLM_TIMEOUT=30
AUDIT_LLM_MAX_OUTPUT_TOKENS=3000
AUDIT_LLM_JSON_MODE=false
```

BASE_URL 填基础地址，程序追加 /chat/completions。例如 http://10.0.0.10:8000/v1 对应 http://10.0.0.10:8000/v1/chat/completions。不同网关填写自己的基础路径，避免重复填写 /chat/completions。容器中的 127.0.0.1 指容器自身；宿主机或其他服务器上的模型请填写容器可达的内网地址。

API Key 仅传给 Agent Worker，不通过前端/API 返回，也不写入代码或 GitHub。含特殊字符的 dotenv 值使用单引号。无认证自建网关可留空 API Key。修改后重新创建 API 和 Agent Worker，使容器环境生效。

```bash
chmod 600 .env
./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend agent-worker
./manage.sh logs --tail=100 agent-worker
```

首次未配置模型时，AUDIT_LLM_PROVIDER=mock 可测试完整工作流。Mock 输出 needs_review、置信度 0，不新增真实 AI 发现。OpenAI 请求失败时任务显示失败，修复配置后可重新启动。

## 接口兼容要求

- POST {BASE_URL}/chat/completions，非流式，支持 messages、model、temperature、max_tokens。
- 认证为 Authorization: Bearer {API_KEY}。模型需要支持 OpenAI function tool calling，接受 tools/tool_choice，返回 assistant.tool_calls 或最终 JSON 文本。
- 最终结果经 Pydantic 校验，引用本次候选 ID 和已提供证据 ID。允许有界修正，累计最多 6 次模型调用。
- 默认不发送 response_format。网关支持 JSON Object 模式时设置 AUDIT_LLM_JSON_MODE=true，发送 response_format={"type":"json_object"}。
- 请求超时默认 30 秒，范围 1 至 60 秒。输出预算范围 256 至 8000，响应体最多 2 MiB。不跟随 HTTP 重定向，不读取宿主代理环境，不自动重试或切换服务。
- HTTPS 默认校验证书。企业 CA 可通过自定义 Compose 覆盖文件只读挂载给 agent-worker，设置容器内 AUDIT_LLM_CA_BUNDLE 路径，保持证书校验。

## 页面使用

1. 上传代码并完成静态扫描，上下文索引为 indexed 或 partial。Phase 3 之前的任务需重新扫描。
2. 在任务详情的 AI 审计区域选择全部已启用流程、安全规范审计或漏洞候选调查。
3. 设置候选上限与上下文预算，启动审计。HTTP 立即返回任务，独立 agent 队列后台执行。
4. 页面自动刷新状态，展示模型模式、工具日志、摘要、误报判断、模型置信度、建议及程序绑定证据。
5. 漏洞详情显示历次 AI 分析，人工确认和误报操作继续独立保存。

Semgrep 发现与未被规则覆盖的数据流构成候选。每次最多 20 个、默认 8 个，按文件/行号及数据流 ID 的稳定顺序截取。达到上限会提示覆盖限制，当前不保证全仓库 AI 覆盖。

调查已有发现时，结果保存在独立 assessment，保留原规则严重程度、置信度和审核记录。未被规则覆盖的数据流经真实模型判为 likely_vulnerable，且程序确认 Source/Sink 关联完整时，可创建 engine=ai、status=pending 的发现，按指纹去重。缺少完整依赖证据的结论降为 needs_review。

## 模块与边界

- app/llm 提供协议与适配器，app/agent 提供状态图、任务、工具、Skills、输出及持久化。静态扫描引擎独立运行。
- LangGraph 使用 model → tools → model 循环，最终 validate。结构或证据无效时有界修正。流程在内存运行，不接托管图服务或外部 Checkpointer。Compose 关闭 LangSmith/LangChain tracing。
- 工具仅包括 search_symbols、get_context、get_relations、get_flows、get_security_skill，均限定当前快照。Skills 是受版本控制的内置数据，不加载用户仓库的指令文件。
- 仓库代码、注释和工具结果均为不可信数据，结合提示词边界、工具白名单、快照与证据校验限制模型能力。
- 路径、行号、SHA256、代码片段与 Source/Sink 关系来自程序索引和原始 ZIP。未知候选、伪造位置字段、未提供证据及重复候选被拒绝。
- Agent Worker 单独连接模型网络并只读挂载上传卷。Scanner Worker 保持原隔离网络。不提供 Shell、构建脚本执行、任意 URL 工具或漏洞利用能力。
- 最多 6 次模型调用、12 次实际工具执行，每条模型响应最多 4 个工具请求。上下文预算按完整 messages 和工具定义序列化后的 UTF-8 字节上界估算，默认 24000、范围 4096 至 64000。精确模型分词器留待接入后适配。单次工具结果最大 16000 字节，超限结果整体拒绝。
- 内层预算 240 秒，Celery 软/硬超时 300/330 秒。工具请求/返回、模型调用、校验拒绝和终态均记录日志，不记录 HTTP 头或远端错误正文。
- 同一扫描只允许一个活动 AI 任务。遗留任务在查询时检查过期，运行超 10 分钟或排队超 60 分钟后标为失败，允许重新发起。重复投递的已领取任务不再执行。
- AI 摘要与结构化分析可在线查看。HTML/PDF/JSON/SARIF 导出留到 Phase 5。

## 本地源码开发

Docker 启动沿用根目录 README，默认 Mock。源码开发需要 Python 3.12、Node.js 24、PostgreSQL、Redis，另见 README 的数据库、上传目录与 Redis 环境配置。

```bash
cd backend
python3.12 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
```

独立终端分别启动 .venv/bin/celery -A app.worker:celery worker -Q scanner --concurrency=1 和 .venv/bin/celery -A app.worker:celery worker -Q agent --concurrency=1。各进程读取一致的数据库、Redis、上传目录，API 与 Agent Worker 读取一致的 provider/base_url/model，API Key 只需传给 Agent Worker。frontend 目录运行 npm ci 和 npm run dev。

## API

| API | 功能 |
| --- | --- |
| GET /api/v1/agent/config | 模式、模型名和配置是否有效，不返回地址/密钥 |
| POST /api/v1/scans/{id}/agent-runs | 异步调查，参数 mode、max_candidates、context_budget |
| GET /api/v1/scans/{id}/agent-runs | 历次 AI 任务 |
| GET /api/v1/agent-runs/{id} | 状态、计数、摘要与错误 |
| GET /api/v1/agent-runs/{id}/events | 增量日志，支持 after |
| GET /api/v1/agent-runs/{id}/assessments | 结构化分析及证据 |
| GET /api/v1/findings/{id}/analyses | 发现关联的历次 AI 分析 |

## 交付验证

后端 66 项测试通过，包含 Mock 闭环、OpenAI 协议、工具调用、证据伪造拒绝、输出修正、缺失证据降级、新 AI 发现去重、接口错误、重定向、超时、活动任务互斥和历史审核保留。前端 TypeScript 与 Vite 生产构建通过，Python 依赖检查和 Alembic 模型一致性检查通过。

使用真实 PostgreSQL、Redis、Celery 与现有离线部署完成运行升级，迁移至 0004，历史数据与端口配置保留。浏览器验证异步启动、日志、分析与人工审核历史。通过独立容器中的本地 OpenAI 格式测试服务验证真实 HTTP、Bearer 认证、原生工具调用和跨文件证据校验。企业内部模型的连通性与推理效果需在用户填写配置后验证。
