# Phase 6 可选隔离验证

新增 Verification Engine 接口、专用 Celery 队列/Worker、受控 Harness 协议、人工授权、运行证据和报告关联。默认关闭，普通扫描、AI 调查和报告不依赖验证服务。

首版采用用户预置的非破坏性回归用例。平台向登记的隔离 Harness 请求固定 case_id，由 Harness 在自己的隔离测试环境执行已审查用例，返回签名运行观测。平台不上传代码、不生成漏洞利用载荷、不执行仓库构建脚本或 Shell，也不提供通用 URL/命令工具。企业真实项目的动态测试与仪器化需要由环境负责人接入，平台无法凭协议签名独立证明外部 Harness 的测试实现正确。

## 内网应用更新

复用 Phase 5 的运行依赖，无需重新构建或导入镜像。下载本次 Release 的 ai-security-audit-application.tar.gz 和同名 .sha256 文件。升级前备份 PostgreSQL、上传卷、报告卷和验证配置，等待已有任务结束。

```bash
cd /data_disk/w00918904/sn0w1e/ai-security-audit-offline
sha256sum -c ai-security-audit-application.tar.gz.sha256
mkdir phase6-upgrade
tar -xzf ai-security-audit-application.tar.gz -C phase6-upgrade
bash phase6-upgrade/application-update/install.sh "$PWD"
./manage.sh ps
```

API 自动执行 Alembic 0006，增加 verification_runs、verification_events。保留原模型配置、数据库、上传卷、报告及 *:8089 设置。首次安装创建默认关闭的 verification/config.json 和空的 verification-secrets.env，不启用新 Worker，不进行验证请求。

安装器生成权限为 600 的 compose.verification-runtime.yaml，复用当前后端镜像及数据库/Redis连接参数。后续更新中，已运行的可选 Verification Worker 会在停止任务后重新创建，未启用的保持关闭。manage.sh 自动加载 runtime、application、verification-lab（仅显式演示时存在）、verification-runtime 和 expose 配置。不要手动修改生成的 verification-runtime 文件。

## 接入真实隔离环境

1. 环境负责人提供固定回归 Harness，其服务只能部署在经过批准的隔离内网。为该部署准备与扫描 ZIP SHA256 一致的代码版本、已审查非破坏性用例，以及能够关联到扫描证据的运行插桩。
2. 管理员编辑 verification/config.json，登记精确快照、私有 IPv4 服务、用例和授权有效期。
3. 在部署目录 .env 配置独立提交凭证 AUDIT_VERIFICATION_OPERATOR_TOKEN，在 verification-secrets.env 配置独立 Harness HMAC 密钥。可用 openssl rand -hex 32 生成。不要复用 LLM API Key 或数据库密码。
4. 创建或重新创建 API 与专用 Worker，在已人工确认的漏洞详情填写授权说明、提交令牌并勾选隔离与非破坏性授权，再启动验证。

登记示例中的占位符必须自行替换。authorized_until 使用带时区的有效截止时间。

```json
{
  "enabled": true,
  "environments": [{
    "id": "company-lab",
    "name": "授权回归环境",
    "base_url": "https://10.20.30.40:9443",
    "mode": "instrumented",
    "repository_sha256": "替换为扫描 ZIP 的64位SHA256",
    "authorization_reference": "替换为授权工单编号",
    "authorized_until": "替换为带时区的ISO8601时间",
    "isolated": true,
    "key_env": "AUDIT_VERIFICATION_KEY_COMPANY_LAB",
    "timeout_seconds": 10,
    "cases": [{
      "id": "command-regression",
      "name": "已审查的命令调用回归",
      "finding_types": ["command_injection"],
      "required_roles": ["source", "sink"],
      "non_destructive": true
    }]
  }]
}
```

```dotenv
# 加入现有 .env，保留数据库和模型配置
AUDIT_VERIFICATION_OPERATOR_TOKEN='独立随机提交令牌，32至256字符'
```

```dotenv
# verification-secrets.env，仅注入 Verification Worker
AUDIT_VERIFICATION_KEY_COMPANY_LAB='与外部Harness约定的独立随机HMAC密钥'
```

```bash
chmod 600 .env verification-secrets.env
chmod 644 verification/config.json
./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend
./manage.sh --profile verification up --no-build --pull never --no-deps --force-recreate -d verification-worker
./manage.sh --profile verification logs --tail=100 verification-worker
```

Verification Worker 无对外端口、只读应用/上传/配置目录、只读根文件系统、64 MiB 临时盘、512 MiB 内存、0.5 CPU、64 PID，不挂载 Docker Socket。它与 LLM Worker 分离，不接收 LLM 凭据；提交令牌只传给 API，Harness 密钥只传给 Verification Worker。生成的运行配置文件可能包含现有数据库/Redis连接参数，保持其 600 权限。

## 范围与授权

- 只接受登记文件中的 RFC1918 IPv4 字面地址，即 10/8、172.16/12、192.168/16。不解析目标 DNS，不允许公网、环回、链路本地、云元数据、IPv6、URL 用户名密码、查询参数或自定义路径。固定请求路径为 /v1/verify。
- 默认要求 HTTPS 并校验证书。企业 CA 可放入 verification 目录，登记 ca_file 为容器内 /etc/audit-verification/对应文件名。只有已批准的隔离网络演示/测试环境才显式设置 allow_http=true。
- 每个环境绑定一个精确扫描 ZIP SHA256。可从扫描报告 JSON 的 repository.sha256 获取；仅代码相同、ZIP 字节不同也需更新登记。登记中不保存密钥值，只保存固定前缀的环境变量名。
- 仅接受已完成静态扫描中当前人工确认的发现。记录具体 FindingReview ID，排队期间或请求完成前审核发生变化、登记变更/禁用、授权过期或仓库摘要变化，均停止或拒收结果。Mock Scanner 发现不能用于验证。
- 页面提交需要独立随机令牌、授权编号、至少十字说明和显式确认。令牌作为该功能的持有者提交凭证，不等同于企业 SSO/RBAC。它不落库、不写入报告、不提供给模型工具；真实企业身份集成仍需后续接入。
- 同一发现和同一环境各最多一个活动执行槽。Worker 不自动重试，不跟随重定向，不使用宿主 HTTP 代理。单次请求/响应最多 64 KiB，超时配置 1–15 秒；响应持续时间同时受预算检查，单次阻塞读取最多该超时。任务软/硬超时为 60/75 秒。
- 支持取消。排队取消后不会执行；运行中已发送的请求无法撤回，取消后忽略其返回。执行槽保留到 Worker 应答或五分钟过期，避免取消导致并发请求。排队超过六十分钟的遗留任务也会释放。
- 撤销已批准任务应禁用/更新登记或取消任务。仅轮换提交令牌不会撤销已批准的在途任务。

## Harness 协议 audit-verification/1

接口为 POST {base_url}/v1/verify。请求为 UTF-8 JSON，平台使用排序键、紧凑分隔符的 canonical JSON 序列化。头 X-Audit-Signature 的值为十六进制 HMAC-SHA256(key, b"request\n" + 原始请求字节)。密钥不随 HTTP 请求发送。

用例 ID 应代表经过审查的不可变版本。变更测试实现或边界时应登记新 ID，并让 Harness 仅接受其已批准版本；平台无法检查外部服务私自替换的测试代码。

请求包含 protocol、run_id、随机 nonce、issued_at、case_id、repository_sha256、finding_id、finding_type、finding_fingerprint、authorization_reference、authorized_until、non_destructive 和 evidence。evidence 仅包含程序确定的 ID、role、file_path、line、sha256，不发送代码片段、Shell、URL或自定义载荷。Harness 必须校验签名、时效、仓库、用例和授权；禁止将请求字段拼接成命令执行。外部 Harness 还需自行限制测试运行时间、并发、资源和网络范围；平台取消接收结果或 HTTP 超时无法停止已在外部运行的测试。

响应为 HTTP 200、未压缩的 JSON。头 X-Audit-Signature 使用 HMAC-SHA256(key, b"response\n" + 原始响应字节)。完整字段可参考 app/verification/schemas.py 的 HarnessReceipt，核心格式如下。

```json
{
  "protocol": "audit-verification/1",
  "run_id": "与请求一致",
  "nonce": "与请求一致",
  "request_sha256": "请求canonical JSON的SHA256",
  "repository_sha256": "与请求一致",
  "case_id": "与请求一致",
  "mode": "instrumented",
  "non_destructive": true,
  "completed_at": "带时区的ISO8601时间",
  "outcome": "reproduced",
  "summary": "本预置用例的运行观测与限制",
  "events": [{
    "evidence_id": "来自请求的证据ID",
    "trace_id": "本次真实运行轨迹ID",
    "sequence": 1,
    "observed": true,
    "note": "插桩记录的实际观测"
  }]
}
```

平台校验签名、Pydantic Schema、nonce、请求摘要、快照、用例、模式和六十秒时钟窗口。外部 Harness 与平台需保持时钟同步。未知证据、伪造文件位置字段、重复序号、跨任务重放或压缩响应被拒绝。

注入/危险内存等候选需要已有 Source/Sink 数据流，响应还需提供同一 trace_id 中 Source 在前、Sink 在后的观测，且对应同一条程序索引依赖。reproduced 需要二者 observed=true；not_reproduced 需要 Source=true、Sink=false 的显式用例观测。缺少关联证据则降为 inconclusive。规范类可登记 required_roles=["assertion"]，关联发现位置的固定断言。声明 roles 不能绕过注入类的 Source/Sink 要求。

结果分为“本用例复现”“本用例未复现”“证据待核实”。未复现只代表该用例，不能自动标记误报。签名证明回执来源与完整性，不证明外部实现的行为正确；环境负责人须确保插桩、代码版本和测试边界真实可信。模型判断、验证结果与人工审核独立。

## 可选协议演示

演示仅在内部 Docker 网络执行内存字符串操作，不导入、构建或运行目标仓库，所有结论固定为“证据待核实”。它用于验证队列、签名、页面和报告联动。

在新安装且仍默认关闭的部署目录，先准备一份带已确认 Source/Sink 发现的静态扫描，从报告 JSON 复制 repository.sha256。下面的设置工具只处理默认关闭、没有已有凭据的环境；拒绝覆盖现有启用登记、令牌或实验网络配置。

```bash
cd /data_disk/w00918904/sn0w1e/ai-security-audit-offline
audit_runtime_image=$(docker inspect --format '{{.Config.Image}}' "$(./manage.sh ps -q backend)")
docker run --rm --pull=never --network none \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$PWD,dst=/deployment" \
  --mount "type=bind,src=$PWD/application/backend,dst=/app,readonly" \
  "$audit_runtime_image" python -m app.verification.demo_setup \
  --deployment /deployment --runtime-image "$audit_runtime_image" \
  --repository-sha256 替换为实际64位SHA256 --acknowledge-isolated-demo

./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend
./manage.sh --profile verification --profile verification-demo up --no-build --pull never --no-deps -d verification-demo verification-worker
```

工具生成两小时有效的 fixture 登记、独立密钥和提交令牌，不打印秘密。令牌保存在部署根目录 verification-operator-token.txt（600），由操作者复制到漏洞详情的令牌输入框。演示网络为 internal 的 172.30.60.0/24，无发布端口；如子网冲突，需同时修改 compose.verification-lab.yaml 的网络/地址及登记的 base_url。真实环境不要加载演示网络覆盖文件。

停用演示时先停止可选服务、禁用登记，再移除演示网络覆盖文件。保留验证数据库记录可供审计。

```bash
./manage.sh --profile verification --profile verification-demo stop verification-worker verification-demo
# 将 verification/config.json 的 enabled 改为 false
# 确认无活动任务后移除仅用于演示的 compose.verification-lab.yaml
```

## 页面、日志与报告

漏洞详情增加隔离验证区域，展示环境、授权范围、用例、状态、运行观测和程序代码证据。审计事件同时保存在 VerificationEvent 与扫描 AuditLog。日志不保存提交令牌、HMAC 密钥、完整目标地址或远端错误正文。

新报告 JSON schema_version 为 1.1，包含 verifications；读取旧 1.0 快照仍兼容，历史已生成文件不会重写。HTML/PDF 展示验证记录和演示标记，SARIF properties.verifications 记录结论与回执摘要。生成报告前需等待当前验证释放执行槽。

| API | 功能 |
| --- | --- |
| GET /api/v1/verification/environments?finding_id= | 当前快照可用的登记元数据，不返回目标地址或密钥 |
| POST /api/v1/findings/{id}/verifications | 显式授权提交预置用例 |
| GET /api/v1/findings/{id}/verifications | 分页查看历史，limit/offset |
| GET /api/v1/verifications/{id} | 状态、用例结果及程序绑定证据 |
| GET /api/v1/verifications/{id}/events | 增量执行事件，after |
| POST /api/v1/verifications/{id}/cancel | 持提交令牌取消/拒收结果 |

## 开发验证

依赖保持与 Phase 5 一致，运行 backend/.venv/bin/python -m pytest backend/tests 和前端 npm run build。单元测试通过 MockTransport 验证签名协议与 instrumented 回执接受条件；Docker 演示只验证 fixture 模式真实 HTTP 调度。企业项目的实际动态复现未在本仓库提供的演示中验证，需要用户自己的授权 Harness 与真实插桩用例。

本次验证：后端 124 项测试通过，前端 TypeScript 检查及生产构建通过，Alembic 0006 与模型一致；在 Docker Compose 2.24.7 上完成默认关闭部署、显式页面授权、真实 HTTP fixture、签名证据、报告关联，以及启用可选服务后的应用升级。升级保持模型配置、验证凭据和历史记录，停用演示后默认服务列表仍为六个核心服务。
