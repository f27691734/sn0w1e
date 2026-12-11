# 本地安装与启动

当前开发版本完成 Phase 1 信息收集、Phase 2 威胁面分析与 Phase 3 代码调查和候选，真实模型质量尚待内网验收，未包含最终报告阶段。不要把旧 V1/V2 部署包与当前源码混用。本轮没有操作用户服务器。

## 依赖

Docker 部署需要 Docker Engine 和 Compose v2；联网构建需要访问 Docker/PyPI/npm。内网机器只导入完整离线镜像包，不在服务器下载外源依赖。

不使用容器开发时：Python 3.12、Git、Node.js 24、PostgreSQL 17、Redis 7。Python 依赖使用 `pip install -e '.[test]'`；前端使用 `npm ci`。模型配置使用已有 OpenAI 兼容环境变量，见 security-agent/README.md。

## 联网启动

```bash
cp .env.example .env
# 设置 POSTGRES_PASSWORD、AUDIT_LLM_PROVIDER、URL、模型名和 Key。
docker compose config --quiet
docker compose up --build -d --wait
docker compose ps
```

服务为 frontend、backend、agent-worker、scanner-worker、postgres、redis。agent-worker 只消费 security-agent 队列，scanner-worker 只消费 scanner/reports。默认监听 0.0.0.0:8089，可通过 AUDIT_BIND_ADDRESS 与 AUDIT_PORT 调整。当前没有登录模块。

前端新建任务默认使用真实模型；可以显式选择模拟模式。对话记录默认关闭，开启后会保留受限上下文的模型交互。当前任务执行信息收集、威胁面分析和代码调查，生成待人工复核的安全候选。

## 离线部署

联网构建机器生成完整包的方法见 offline-deployment.md。将完整包带入内网后，在本项目根目录解压，以 root 执行 `bash start.sh`；后续使用 `./manage.sh ps`、`./manage.sh logs -f agent-worker`。首次启动自动准备项目内 data 绑定目录；不会迁移全局 Docker Root。镜像层及有限容器日志仍由 Docker 管理，系统盘需有可用空间。

目录包含 compose.yaml、compose.application.yaml、docker-compose、manage.sh、start.sh、application、images.tar.gz、.env.example、校验文件和 SECURITY-AGENT 文档。没有旧 V2 或 verification 覆盖文件。

旧环境需要另行按本项目范围停止旧容器并安装新完整包；本次代码清理没有执行该操作，也没有删除数据库或 Docker 卷。共享主机可继续使用项目专属 data 绑定目录，禁止迁移全局 Docker Root 或清理其他人的容器。
