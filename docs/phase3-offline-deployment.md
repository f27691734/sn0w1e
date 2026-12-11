# Security Agent Phase 1–3 完整离线重部署

适用：Ubuntu 18.04 / Docker 20.10、Linux x86_64 内网测试环境。包含四类镜像、Compose v2.24.7、前后端应用、数据库迁移至0017和说明。需要目标机器已有 Docker；不需要 apt、pip、npm 或公网拉取镜像。

**下载本 Release 的完整包，不要下载旧 V2 的 application 更新包，也不要使用 GitHub 自动生成的 Source code ZIP 代替镜像包。**

## 1. 上传文件

将以下文件传入 `/data_disk/w00918904`，放在项目目录外：

- ai-security-audit-phase3-linux-amd64.tar.gz
- ai-security-audit-phase3-linux-amd64.tar.gz.sha256
- reset-sn0w1e-test.sh

## 2. 清理本项目测试容器，隔离旧目录

以 root 执行：

```bash
cd /data_disk/w00918904
sha256sum -c ai-security-audit-phase3-linux-amd64.tar.gz.sha256
bash reset-sn0w1e-test.sh
```

重置脚本仅处理 Compose project 标签为 `sn0w1e` 的容器、未被其他容器使用的该项目数据卷和网络。旧目录移到 `sn0w1e.before-phase3.<时间>`，其中旧 .env 可供找回模型参数。旧 Docker 数据卷会删除，不能恢复其数据库。不会删除其他项目或迁移全局 Docker Root，不执行全局 prune。

## 3. 解压到工作根目录并启动

```bash
tar -xzf ai-security-audit-phase3-linux-amd64.tar.gz \
  -C /data_disk/w00918904/sn0w1e --strip-components=1
cd /data_disk/w00918904/sn0w1e
bash start.sh
./manage.sh ps
./manage.sh exec -T backend alembic current
```

预期：6个服务启动，数据库版本0017。访问 `http://服务器IP:8089`；默认绑定 `0.0.0.0:8089`。当前没有登录账号。

首次启动生成随机数据库密码并自动建立 `./data` 项目绑定目录；数据库、Redis、上传、报告及应用临时目录在数据盘。Docker 镜像层和有限容器日志仍在 Docker 自己的数据目录，因此系统盘仍需足够导入镜像的可用空间。

目录布局为 `application/`、`data/`、`compose*.yaml`、`manage.sh`、`start.sh`，无需额外进入一层子目录。后续应用更新可以替换应用包；本次为替换旧 V2 而重新部署。

## 4. 配置真实模型

```bash
nano .env
```

保留自动生成的数据库密码，在 .env 填写：

```dotenv
AUDIT_LLM_PROVIDER=openai
AUDIT_LLM_BASE_URL=http://你的内部模型地址/v1
AUDIT_LLM_MODEL=你的模型名称
AUDIT_LLM_API_KEY=你的密钥
AUDIT_LLM_MAX_OUTPUT_TOKENS=8000
AUDIT_LLM_TIMEOUT=60
AUDIT_SECURITY_AGENT_TOOL_PROTOCOL=native
```

不支持原生工具协议时显式选择 json_actions。密钥不要发到 GitHub 或粘贴到公开日志。

```bash
./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend agent-worker
curl -fsS http://127.0.0.1:8089/api/v1/security-agent/capabilities
./manage.sh logs -f --no-color --tail=50 agent-worker
```

未配置模型时，可在新建扫描页面明确选择模拟模式验证部署。模拟不会生成真实漏洞，不能作为审计质量验收。

## 当前能力与验收边界

新上传直接进入信息收集→威胁面分析→全量基础审计与主动代码调查，结果为中文待复核候选。静态扫描仅为可选辅助，不是启动前提。覆盖不等于无漏洞。真实模型质量仍需内网 A–E 验收；详细规范及已通过工程测试见包内 SECURITY-AGENT/phase-3.md 和 phase-3-acceptance.md。

无 PoC、动态验证或自动利用。不要把旧 verification 或 agent-v2 覆盖配置复制进新目录。
