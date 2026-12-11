# AI Security Audit Platform

企业内部代码安全审计平台。当前唯一 AI 引擎是 `backend/app/security_agent`，已完成 Core、Artifact Engine、Phase 1 信息收集、Phase 2 威胁面分析与 Phase 3 全量基础审计和主动漏洞调查。真实内部模型语义质量尚待内网验收。

旧 V1/V2 Agent、候选驱动工作流、旧前端面板及动态验证运行代码已清理。历史版本可从 Git 提交记录恢复，不在当前运行目录保留副本。历史数据库表与迁移保留，不自动删除已有发现、人工审核或报告。

- [当前架构](docs/architecture.md)
- [开发顺序与边界](docs/implementation-plan.md)
- [Security Agent 实现与模型配置](docs/security-agent/README.md)
- [Phase 1 详细流程](docs/security-agent/phase-1.md)
- [Phase 2 详细流程](docs/security-agent/phase-2.md)
- [Phase 2 验收报告](docs/security-agent/phase-2-acceptance.md)
- [Phase 3 详细流程](docs/security-agent/phase-3.md)
- [Phase 3 验收报告](docs/security-agent/phase-3-acceptance.md)
- [本次清理范围及验收](docs/security-agent/retired-cleanup.md)
- [本地安装与启动](docs/clean-deployment.md)
- [离线打包](docs/offline-deployment.md)
- [应用与运行镜像更新](docs/application-updates.md)

前端新建任务直接上传到 AI 分析接口，不以静态扫描为前置。依次执行 Phase 1 → Phase 2 → Phase 3，产出中文候选和阶段产物后停止，供人工复核；模拟模式与真实模型模式分开。可选辅助 Semgrep 不作为启动前提。原有静态分析、Context Engine、Finding/人工审核和通用四格式报告保留为独立底层能力，规则扫描 API 仍可使用。

运行需要 Docker Engine 与 Compose v2。联网开发还需 Git；不使用 Docker 时，后端需要 Python 3.12 与 Git，前端需要 Node.js 24，数据服务需要 PostgreSQL 17 和 Redis 7。Python/npm 依赖分别在 backend/pyproject.toml、frontend/package-lock.json 中。

```bash
cp .env.example .env
# 修改 POSTGRES_PASSWORD；按需填写 OpenAI 兼容模型配置。
docker compose config --quiet
docker compose up --build -d --wait
```

默认访问 `http://服务器IP:8089`，监听地址可在 `.env` 设置 AUDIT_BIND_ADDRESS。当前没有登录模块；不提供虚构测试账号。本批代码清理未进行生产部署。
