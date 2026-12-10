# AI Security Audit Platform

正在按照新任务书独立重写 Security Agent，上传后直接启动 AI 流程，不以静态扫描为前置条件。当前已交付 Agent Core、Artifact Engine 与 Phase 1 信息收集工程闭环，真实内部模型语义待验收，Phase 2/3 未实现，尚不能替代完整审计；见[重写状态、开发运行与分批验收](docs/security-agent/README.md)。以下 V1/V2 内容为保留的历史实现说明。

最新结果展示更新：参见 [中文风险摘要、结果分组与可导航报告](docs/agent-v2/results-and-reports.md)。已有 V2 审计可复用原结果重新生成中文报告，原始分析与人工审核保留。

Agent V2 累计实现 R0–R7：独立项目编排、全量基础审计、五驱动主动探索、双向上下文、独立挑战、误报反思、CVSS 3.1、人工审核、双报告和持久化并发恢复。默认保留 V1，使用配置显式选择 V2。参见 [架构与实现](docs/agent-v2/r4-r7.md)、[累计升级与启动教程](docs/agent-v2/local-upgrade-r7.md)、[验收报告](docs/agent-v2/r4-r7-acceptance.md)、[阶段进度与归并异常](docs/agent-v2/observability.md)。本地安装情况与历次确认见[本地部署状态](docs/agent-v2/local-deployment-status.md)。

内部代码安全审计平台。Phase 6 支持五语言静态扫描、结构化上下文、OpenAI 兼容 AI 调查、人工审核、四格式报告，以及可选授权隔离 Harness 验证。保留 Mock 与协议演示模式。

AI 审计新增默认关闭的“记录完整对话”开关，可按轮查看请求、原始响应、工具参数/返回、预算过滤和输出校验。仅记录新任务，使用小应用包更新即可。[对话追踪与更新说明](docs/agent-tracing.md)

## Phase 6 可选隔离验证

默认关闭，复用 Phase 5 镜像，安装小应用包即可升级。真实回归需要登记授权环境和预置用例，使用独立提交令牌及签名证据，不开放任意 Shell 或公网目标。[Phase 6 更新、授权登记与 Harness 协议](docs/phase6.md)

## Phase 5 报告与质量验证

新增报告管理和四格式导出。首次升级使用包含 ReportLab 与嵌入中文字体的运行升级包，已包含配套应用。保留 Phase 4 模型配置。[Phase 5 升级、报告和质量回归教程](docs/phase5.md)

## Phase 4 AI 审计与模型配置

首次升级使用包含 LangGraph 依赖的运行升级包，已包含配套应用更新。默认 Mock，可在部署目录 .env 填写模型基础地址、模型名和 API Key。[Phase 4 升级与模型接入教程](docs/phase4.md)

## 历史 Phase 3 应用包更新

历史 Phase 3 版本可在 Phase 2 运行环境上安装小应用包接入上下文引擎，当前 Phase 4 请使用上方运行升级教程。[Phase 3 功能和升级教程](docs/phase3.md)

## 从 Phase 1 升级到 Phase 2

本次新增 Semgrep 和 Tree-sitter 运行依赖，已有内网部署先安装一次运行升级包，其中包含新镜像和配套应用包。[Phase 2 升级教程](docs/phase2.md)

## 应用更新

普通业务代码更新使用独立应用包，替换挂载的后端代码和前端构建产物后重启应用容器。运行镜像继续提供已安装的依赖。首次切换和后续更新方法见 [应用包更新教程](docs/application-updates.md)。GitHub Actions 会在前后端源码更新后自动发布应用包。

## 内网离线部署

全新部署使用 [Phase 6 完整离线包教程](docs/clean-deployment.md)，一次包含当前功能和全部依赖，工作根目录统一为 `/data_disk/w00918904/sn0w1e`，默认监听 `0.0.0.0:8089`。无需按 Phase 4、5、6 逐次安装。首次安装即提供 manage.sh 和可替换的应用目录。

已有正确运行环境的业务代码更新仍使用小应用包；联网打包方法见 [离线打包说明](docs/offline-deployment.md)。

共享主机系统盘不足时，使用 [仅调整本项目数据存储的补丁](docs/shared-host-storage.md)，将数据库、上传、报告和扫描临时文件挂载到项目 data 目录。该方案不修改共享 Docker 服务。

## 本地安装和启动

### 1. 安装依赖

| 系统 | 需要安装 |
| --- | --- |
| Windows | Git、[Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/)。使用 WSL 2 后端和 Linux 容器模式。 |
| macOS | Git、[Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/)。按本机芯片选择 Apple silicon 或 Intel 安装包。 |
| Linux | Git、[Docker Engine](https://docs.docker.com/engine/install/)、[Compose v2 插件](https://docs.docker.com/compose/install/linux/)。也可安装 Docker Desktop。 |

启动 Docker 后运行 `git --version`、`docker version` 和 `docker compose version` 检查安装。启动命令使用 `docker compose up --wait`，建议使用当前受支持的 Compose v2。首次构建需要下载 Docker Hub 镜像、PyPI 和 npm 依赖。容器会提供 Python 3.12、Node.js 24、PostgreSQL 17、Redis 7 和 Nginx，宿主机只需安装上表中的软件。

### 2. 克隆代码并配置密码

```sh
git clone --branch main https://github.com/f27691734/sn0w1e.git
cd sn0w1e
```

任选一种方式创建 `.env`。首次创建后，继续使用同一份配置来访问已有 PostgreSQL 数据。

- **手工配置**：将 `.env.example` 复制为 `.env`，为 `POSTGRES_PASSWORD` 填入随机密码。建议使用随机十六进制字符串，避免 shell 和 Compose 的特殊字符转义。
- **macOS、Linux 或 WSL**：已安装 OpenSSL 时可直接执行以下命令。
- **Windows PowerShell**：使用下方 PowerShell 命令生成配置。

macOS、Linux 或 WSL：

```sh
if [ ! -f .env ]; then
  audit_password=$(openssl rand -hex 24) &&
    (umask 077; set -C; printf 'POSTGRES_PASSWORD=%s\nAUDIT_PORT=8089\n' "$audit_password" > .env)
fi
```

Windows PowerShell：

```powershell
if (-not (Test-Path .env)) {
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $bytes = New-Object byte[] 24
    $rng.GetBytes($bytes)
    $password = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
    @("POSTGRES_PASSWORD=$password", "AUDIT_PORT=8089") | Set-Content -Encoding ascii .env
  } finally {
    $rng.Dispose()
  }
}
```

### 3. 启动和检查

```sh
docker compose config --quiet
docker compose up --build -d --wait
docker compose ps
```

在运行 Docker 的本机打开 **http://127.0.0.1:8089**。也可在浏览器打开 `http://127.0.0.1:8089/api/v1/health`，预期返回 `{"data":{"status":"ok"}}`。如果改了 `AUDIT_PORT`，两处地址都要换成新端口。

当前版本没有登录账号。Compose 默认只向宿主机环回地址发布 Nginx 端口，PostgreSQL 和 Redis 在容器内部网络中运行。接入共享网络前，需要另行配置 TLS 和访问控制。

## 用一个 ZIP 验证扫描流程

在任意目录新建 `demo.py`，内容如下：

```python
import hashlib

def digest(data):
    return hashlib.md5(data).hexdigest()
```

将它压缩为普通 ZIP。可使用系统的压缩功能，PowerShell 可执行 `Compress-Archive -Path demo.py -DestinationPath audit-demo.zip`。

1. 在「新建扫描」填写项目名称，上传 ZIP，选择静态扫描，保持两个扫描选项打开并提交。
2. 在任务详情等待「已完成」，检查语言为 Python，文件索引显示已解析。
3. 点击「查看发现」，打开弱摘要算法发现，查看文件行号和代码证据，提交「确认发现」或「标记误报」。审核历史会显示备注。
4. 返回 Dashboard 检查任务与发现统计。

静态扫描按服务器内置规则分析代码。要验证 Mock 模式，可在扫描引擎中选择 Mock 演示，并在源文件注释中加入 `AUDIT_MOCK_STANDARD` 或 `AUDIT_MOCK_FINDING`。上传上限为 32 MiB，最多 5,000 个成员，声明的解压总大小上限为 128 MiB。超过 2 MiB 的单个源文件会被跳过并记录事件。

## 日常操作与排错

| 场景 | 操作 |
| --- | --- |
| 查看日志和运行状态 | `docker compose ps`、`docker compose logs --tail=100 frontend backend scanner-worker` |
| 8089 端口已占用 | 在 `.env` 中将 `AUDIT_PORT` 改为一个未占用的端口，再运行 `docker compose up -d --wait`。 |
| 页面打不开 | 检查 Docker 已启动、服务通过健康检查，并访问 Docker 宿主机上的端口。 |
| 任务长期排队 | 检查 `docker compose logs --tail=100 backend scanner-worker redis`。修复队列连接后，可重新提交失败的任务。 |
| 数据库密码错误 | 核对 `.env` 与初始化数据卷时的密码。已有 PostgreSQL 卷的密码需通过数据库管理流程修改。 |
| 停止服务并保留数据 | `docker compose down`。PostgreSQL、Redis 和上传文件分别保存在命名卷中。 |
| 拉取更新并重新部署 | `git pull --ff-only` 后执行 `docker compose up --build -d --wait`。启动时会执行 Alembic 升级。 |

首次构建遇到企业 TLS 代理时，可以给两个 Dockerfile 的依赖安装步骤挂载名为 `build_ca` 的 BuildKit secret。Python 需要包含代理 CA 的信任链，Node 使用代理 CA 作为额外信任根。下方 Codex Cloud 命令可用作 Compose 配置示例。

## 本地运行测试和前端构建

仅在宿主机直接运行开发命令时，额外安装 **Python 3.12（含 pip 和 venv）** 与 **Node.js 24（含 npm）**。后端测试使用 SQLite 和临时存储。

在仓库根目录执行以下命令。Phase 2 后端依赖 Semgrep 和 Unix 资源限制，Windows 开发请使用 WSL 2 或 Docker 的 Linux 环境。前端可在安装 Node.js 24 的本机构建。

```sh
cd backend
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/python -m pytest

cd ../frontend
npm ci
npm run build
```

[架构](docs/architecture.md) · [实施计划](docs/implementation-plan.md)

## 在 Codex Cloud 的 TLS 代理下重新构建

运行下列命令前先生成 `.env`。使用临时 Compose 覆盖配置向构建步骤提供 CA。

```sh
(
  set -eu
  : "${CODEX_PROXY_CERT:?Missing Codex proxy CA path}"
  audit_ca_override=$(mktemp)
  trap 'rm -f -- "$audit_ca_override"' EXIT
  cat > "$audit_ca_override" <<'YAML'
services:
  backend:
    build:
      secrets:
        - source: pip_ca
          target: build_ca
  frontend:
    build:
      secrets:
        - source: node_ca
          target: build_ca
secrets:
  pip_ca:
    file: /etc/ssl/certs/ca-certificates.crt
  node_ca:
    file: ${CODEX_PROXY_CERT}
YAML
  docker compose -f compose.yaml -f "$audit_ca_override" build backend frontend
  docker compose up --no-build -d --wait
)
```
