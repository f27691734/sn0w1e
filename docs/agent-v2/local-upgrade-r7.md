# 累计 R0–R7 本地升级与运行

本教程适用于从 V1 累计升级 R0–R7，以及已经安装 V2 后的累计应用更新。安装由用户在本地执行；实际部署状态见 [部署记录](local-deployment-status.md)。工作根目录沿用 `/data_disk/w00918904/sn0w1e`。不要清空目录、删除卷、执行全局 prune 或更改共享 Docker daemon。正在运行长时间审计时，先安排任务结束后的更新窗口。

## 当前服务器的推荐入口

用户已核对：运行镜像 `offline-ec29c1423698`、Python 3.12.16、数据库 0007、绑定 `0.0.0.0:8089`，已有 application/data/storage overlay。累计包增加了专用入口：

```bash
bash application-update/deploy-v2.sh /data_disk/w00918904/sn0w1e --check
bash application-update/deploy-v2.sh /data_disk/w00918904/sn0w1e
```

第一条仅预检查依赖、数据库版本、报告挂载和 Agent 写权限；第二条先在工作根下备份并验证数据库及配置，再累计安装、启用 V2、核对 0012 和 R7 API。保留模型地址、API Key、密码及端口；Agent 报告沿用现有报告挂载，新增 compose.agent-v2.yaml 不更改其他服务存储。数据库/Redis不重建，不拉镜像。需要仅切回 V1 新任务入口时执行 `bash application-update/rollback-v1.sh /data_disk/w00918904/sn0w1e`，不降级数据库。

预检查出现任何依赖或目录权限错误时停止，不要跳过检查继续安装。完整操作与本次 Cloud 预演记录见包内 `DEPLOY-V2.md`。本文后续保留标准应用安装方式，优先使用上述专用入口。

## 依赖与更新形式

本次没有新增 Python/npm 运行依赖。已有 Phase 6 运行镜像若与当前 `backend/pyproject.toml` 一致，可继续使用应用包替换机制，无需为 Python 代码或 Vue 静态资源重新构建运行镜像。安装脚本会比较依赖清单，若不一致会在停服务前拒绝；此时才需要匹配的离线运行镜像。

构建机需要 Git、Python 3.12+、Node.js 22+、npm 和 Docker Compose v2；内网离线服务器沿用现有 Docker、包内 docker-compose、bash、tar、sha256sum、flock，不需要在宿主机安装 Python/npm 或访问外部源。PDF 使用运行镜像已带的中文字体；缺失时配置 `AUDIT_PDF_FONT`，报告失败可在任务中查询。

联网构建机准备应用更新：

```bash
cd /path/to/sn0w1e
bash scripts/package-application.sh /tmp/audit-v2-r7-release
```

得到 `ai-security-audit-application.tar.gz` 和校验文件，包内包含累计代码、0008–0012 迁移和 AGENT-V2 文档。正式发布前应使用对应已提交的源码版本构建，以便 revision.txt 可准确对应 Git 提交。本轮未推送/发布；不要用旧下载包或旧 GitHub 提交当成本轮代码。

将应用更新包传入内网，核验后解压到单独的升级目录，不覆盖工作根：

```bash
cd /data_disk/w00918904
sha256sum -c ai-security-audit-application.tar.gz.sha256
mkdir -p audit-v2-r7-upgrade
tar -xzf ai-security-audit-application.tar.gz -C audit-v2-r7-upgrade
```

先备份本项目数据库与配置（不要把 `.env` 发给他人），再安装：

```bash
cd /data_disk/w00918904/sn0w1e
mkdir -p backups
./manage.sh exec -T postgres pg_dump -U audit -d audit -Fc > backups/pre-v2-r7.dump
cp -p .env backups/pre-v2-r7.env
chmod 600 backups/pre-v2-r7.env
bash /data_disk/w00918904/audit-v2-r7-upgrade/application-update/install.sh /data_disk/w00918904/sn0w1e
./manage.sh ps
```

安装脚本只操作当前 Compose 项目的服务，保留本项目数据目录与其他人的容器。后端启动时执行 `alembic upgrade head`，从旧版本累计升级到 0012；不会要求已存在 V2 表。应用目录备份不等于数据库备份，降级应用前仍须检查数据库兼容性。

## 模型与 V2 开关

在本项目 `.env` 中配置，沿用现有 OpenAI 兼容参数：

```dotenv
AUDIT_AGENT_ENGINE=v2
AUDIT_AGENT_V2_ENABLED=true
AUDIT_AGENT_WORKER_CONCURRENCY=2
AUDIT_LLM_PROVIDER=openai
AUDIT_LLM_BASE_URL=http://model-gateway.internal/v1
AUDIT_LLM_MODEL=填写实际模型名
AUDIT_LLM_API_KEY=填写实际密钥
AUDIT_LLM_TIMEOUT=60
AUDIT_LLM_MAX_OUTPUT_TOKENS=6000
AUDIT_LLM_JSON_MODE=false
```

地址和模型名示例不代表已验证的内部服务；不要在 BASE_URL 末尾重复添加 `/chat/completions`。JSON_MODE 仅在模型服务支持时开启。密钥不写入源码，不返回配置 API。API 和 Worker 的非敏感协议配置需要一致，Compose 已传递相同参数。

重建的是本项目两个服务的**容器配置**，不构建镜像：

```bash
cd /data_disk/w00918904/sn0w1e
./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend agent-worker
curl -fsS http://127.0.0.1:8089/api/v1/agent/config
curl -fsS http://127.0.0.1:8089/api/v1/agent-v2/capabilities
./manage.sh logs --no-color --tail=100 agent-worker
```

应看到 `engine_version=v2`、capabilities.milestone=R7。`configured=true` 表示参数校验通过，不等于已经成功调用模型；模型实际调用仍需启动一项审计并检查响应与事件。

Worker 默认两个执行进程，并在该单个容器中启动 Beat，每 30 秒恢复遗漏的 V2 派发。需要调整并发时修改 AUDIT_AGENT_WORKER_CONCURRENCY 和资源限制；当前配置不要复制多个带 Beat 的 agent-worker 容器。进程并发与每次审计的 concurrency 上限分别控制 Worker 总量和单项目上限。

报告目录增加 Agent Worker 写入权限；使用本项目存储 overlay 时仍落到 `/data_disk/w00918904/sn0w1e/data/reports`。没有更改共享 Docker 根目录。前端端口绑定继续遵循你已有 expose 配置。

## 从页面运行

1. 上传 ZIP 并完成既有静态扫描，建立 CodeFile/Context 索引。静态 Finding 为零也能启动 V2，不要求候选命中。
2. 在扫描详情的 AI 审计面板启动，V2 使用全量基础审计与主动探索；候选上限不会限制覆盖。
3. 调试时开启“记录完整对话”。可以查看基础审计、调查、挑战与反思的请求、响应及工具返回。平台凭据脱敏，仓库代码仍是敏感业务数据。
4. 在 V2 面板查看真实文件/字节覆盖、失败原因、Checkpoint、独立挑战、CVSS、反思和两类报告。
5. 新 Finding 为待审核。使用原有页面确认漏洞、标记误报、写备注；AI 反思只提供建议。之后可生成保留旧版本的新版双报告。

模拟验证可将 PROVIDER 设为 mock。通过现有页面启动时明确标为模拟；原生 API 也可显式指定 `execution_mode=simulation`。模拟不发布漏洞、不计算真实覆盖，不能据此接受模型安全分析质量。

## 原生 API 与恢复

```text
POST /api/v1/agent-v2/project-audits
{
  "job_id": "<完成扫描的 UUID>",
  "execution_mode": "model",
  "context_byte_budget": 32000,
  "baseline_max_calls": 1000,
  "investigation_max_calls": 2000,
  "max_rounds": 12,
  "max_tools": 48,
  "concurrency": 2,
  "reflection_enabled": true,
  "trace_enabled": true,
  "exclusions": []
}
```

POST 返回 202 和持久化 queued 运行，HTTP 不执行审计。`dispatched=false` 表示 Broker 派发未成功，运行仍然保留，可等待 sweep 或调用 recover。

```text
GET  /api/v1/agent-v2/runs/{id}
GET  /api/v1/agent-v2/runs/{id}/coverage
GET  /api/v1/agent-v2/runs/{id}/coverage-files?limit=100&after=-1
GET  /api/v1/agent-v2/runs/{id}/tasks?limit=100
GET  /api/v1/agent-v2/runs/{id}/tasks/{task_id}/checkpoint
GET  /api/v1/agent-v2/runs/{id}/claims?limit=100
GET  /api/v1/agent-v2/runs/{id}/reflections?limit=100
GET  /api/v1/agent-v2/runs/{id}/events?after=0&limit=100
GET  /api/v1/agent-v2/runs/{id}/trace?after=0&limit=50
GET  /api/v1/agent-v2/runs/{id}/trace/{entry_id}
GET  /api/v1/agent-v2/runs/{id}/quality
GET  /api/v1/agent-v2/runs/{id}/reports
GET  /api/v1/agent-v2/runs/{id}/reports/{report_id}/{html|pdf|json|sarif}
POST /api/v1/agent-v2/runs/{id}/reports
POST /api/v1/agent-v2/runs/{id}/recover
POST /api/v1/agent-v2/runs/{id}/control  {"action":"pause|resume|cancel"}
```

分页不能只看第一页就判断覆盖完整；tasks/claims/reflections 的 after 为最后一条 UUID，events/trace 为递增整数，coverage-files 为文件 ordinal。代码证据另用既有 V2 evidence 查询。

Worker 重启后会从已提交的阶段、文件区间和图工具轮次继续；正在进行但未提交的单次调用可能重发。暂停是停止新派发，不能撤销已经发送的模型 HTTP；取消使在途数据库提交无效。失败/预算耗尽不会自动增大预算或自动重新审计；创建新运行明确重试。

开发机也可同步推进同一运行，不启动生产服务：

```bash
cd backend
AUDIT_AGENT_V2_ENABLED=true .venv/bin/python -m app.agent_v2.cli <运行UUID> --drain --max-steps 10000
```

## 回退 V1

将 `.env` 的 `AUDIT_AGENT_ENGINE=v1`，重建 backend 的容器配置即可让新任务使用旧入口。已开始的 V2 任务应先暂停或取消；关闭 V2 时 Worker 不再处理它们。保留数据库 0012 及原数据，**不要执行 Alembic downgrade、down -v 或全局 Docker 清理**。V1 与 V2 历史都可查看。

本轮没有引入登录系统或新测试账号，继续沿用当前内部部署的访问控制边界。
