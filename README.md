# sn0w1e · AI Security Audit Platform

在企业内网用 CodeAgent 复核已获授权的源码。上传 ZIP 并确认模型使用范围后，平台自动安排审阅，展示中文报告、证据和覆盖缺口。审核员可以确认、标记误报、要求补证或重新打开结论。

**内网测试版 · review-2**　文件覆盖看初审，二次复核只处理初审已提出的问题。报告区分证据支持、材料不足、有反证和技术中断，保留人工裁决。模型分数尚未用内网标签校准。[查看流程和验收口径](docs/issue-review.md) · [历史试跑](docs/project-status.md)

## 从哪里开始

| 要做的事 | 入口 |
| --- | --- |
| 找到正确版本、判断当前进度 | [交接记录](docs/project-status.md) |
| 全新安装与启动验收 | [内网部署手册](docs/codeagent-web-review.md) |
| 看调用链、数据表和阶段输入输出 | [CodeAgent Web 架构](docs/architecture.md) |
| 了解版本沿革和调研证据 | [决策记录与研究进展](docs/runtime-roadmap.md) |
| 接手下一轮开发 | [问题清单、优先级与验收条件](docs/implementation-plan.md) |
| 查看当前编码约定和阶段提示词 | [SKILL.md](backend/sn0w1e_runtime/skills/secure-code-review/SKILL.md) · [prompts](backend/app/code_review/prompts/) |

## 当前测试版本

- 本轮面向新建项目，使用独立 Compose、专用 CodeAgent 和新数据目录。见 [当前验收记录](docs/issue-review.md)。此前试跑的源码基线为 `22c541288b80`，对应 [project-review-22c541288b80](https://github.com/f27691734/sn0w1e/releases/tag/project-review-22c541288b80)。核对离线包根目录的 `revision.txt`。同名 ZIP 可能对应其他版本。
- 在新建页面选择**自动规划**。需要单独复核已有要求时才选指定片段模式。真实模式需要授权和可用的 CodeAgent 登录状态。模拟模式仅验证流程。
- 任务使用 `/api/v1/code-review`、PostgreSQL、`review-worker` 和独立的 `codeagent` 容器。没有前置静态扫描或静态回退，不执行上传项目，不做动态验证、PoC 或自动利用。
- 报告包括在线审阅、规范合规统计和 JSON。完成状态描述处理进度。覆盖缺口、待核实结论和人工裁决分别记录。

## 离线运行

准备 Linux amd64、Docker Engine、Python 3、Bash、手册列出的本地镜像及已登录的专用目录。应用 ZIP 附带独立 `docker-compose`、已构建的前端、后端和迁移。镜像和凭据由内网提供。首次安装按[部署手册](docs/codeagent-web-review.md)执行。

开发测试离线包默认监听 `0.0.0.0:8089`，网页免登录且无来源 IP 限制。任何能连到端口的人都能查看源码、调用审阅服务并修改审核结论。仅用于隔离测试环境。已有 a70c5ac 版可按[部署手册](docs/codeagent-web-review.md)原地更新前端。

已部署时，可在含有 `compose.yaml` 和 `docker-compose` 的目录只读检查服务。默认端口为 8089。

```bash
cat revision.txt
./docker-compose --profile live-review ps
curl -fsS http://127.0.0.1:8089/api/v1/health
./docker-compose --profile live-review logs --no-color --tail=30 review-worker codeagent
```

## 历史资料

[三阶段 Security Agent](docs/security-agent/README.md)、[旧平台部署](docs/clean-deployment.md)、[旧应用更新](docs/application-updates.md) 和 [R0～R3 命令行实验](backend/sn0w1e_runtime/README.md) 保留供历史维护。请按任务入口和版本选择文档。历史阶段验收、报告格式和接口开关不代表本次 Web 测试的结果。
