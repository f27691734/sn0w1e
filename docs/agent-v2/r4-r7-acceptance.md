# Agent V2 累计 R0–R7 验收报告

日期：2026-12-10（Asia/Shanghai）。授权范围是剩余 R4–R7 的连续开发与测试，未授权生产部署。本地 R0–R3 尚未安装，本轮也未部署、未推送 GitHub 或触发发布。

## 实现验收矩阵

| 要求 | 实现与验证 |
| --- | --- |
| 核心独立、V1 回退 | 新 audit 模块，不调用 V1 Investigation/RepositoryTools/State；test_boundaries、旧业务回归、新进程 CLI 拦截 V1 导入 |
| Recon 不读业务函数体/调用链 | TaskProcessor 的 recon 分支只用 Metadata/GitMetadata；test_audit_planning 的读取禁用测试、已有 R1 独立性测试 |
| 共享固定 Threat Model | SharedThreatContext + SharedAuditContext，绑定 Profile/快照/版本，拒绝跨版本、跨运行来源；R2 证据拒绝测试与完整工作流 |
| 无静态候选主动规划 | investigation_specs 的五驱动；test_audit_planning、五语言无 Finding 完整流程 |
| 全量基础覆盖 | 原 ZIP 资产台账、UTF-8 无损区间、预算/超限/缺索引原因；R3 覆盖测试与 test_audit_limits |
| 高风险调查与低风险不跳过 | R3 风险调度与低风险名额；R4 source/sink 与每文件 business_logic 任务 |
| 双向、多路径、跨文件 | ContextGateway.paths/expand/flows；test_audit_workflows 使用多入口、跨模块项目与双向调用路径 |
| 多轮 Agent Loop | ProfessionalLoop model → tools → model；OpenAIAdapter 协议夹具，实际持久化工具轮次 |
| 独立 Challenge 和具体反例 | initial_context 不含原推理/置信度/历史；Counterexample 的主体/输入/路径/代码证据为必需，缺少即拒绝 |
| 默认反思与人工权限 | cluster_key 五维聚类；反思只能建议，PublicationGateway 不写人工状态；确认/误报与重复发布、SARIF 人工抑制验证 |
| CVSS 3.1 | Decimal 规范公式、基础/时间/环境指标；固定参考夹具和独立库交叉验证 |
| 双报告与版本保留 | 后台冻结同一版本的漏洞/合规文档，四种导出；审核更新后新建同版本双报告、旧版不变 |
| Checkpoint 与恢复 | TaskGraphSaver 原生 checkpoint/pending writes；test_audit_runtime 新进程继续已提交工具轮次 |
| 并发与失败隔离 | PostgreSQL 同时模型步骤、同锚点 upsert、真实在途旧 Worker 回滚；错误输出/工具/预算只影响相应任务 |
| 实际异步队列 | 独立测试 Redis + PostgreSQL，真实 Celery prefork 与 Beat；sweep 恢复未派发任务，完整生成双报告 |
| 执行日志与对话开关 | 模型/工具/报告/Checkpoint 结构化事件；基础与专业模型完整请求响应开关、凭据/嵌套 JSON 脱敏、大小上限 |
| 累计迁移保护 | 从 0007–0011 分别升级 0012，逐行比较旧数据，运行真实 V2 流程，拒绝有数据的有损降级 |
| 无动态验证/PoC/利用 | 工具白名单无 Shell/写文件/HTTP/verify；V2 不调用原有可选 verification 子系统 |

## 测试结果

| 检查 | 最终结果 |
| --- | --- |
| 后端完整回归，启用 PostgreSQL/Redis 集成测试 | **319 项通过，0 失败、0 跳过**，230.13 秒 |
| 其中：既有业务、扫描、V1、报告、可选验证回归 | 140 项通过 |
| 其中：累计 V2 | 179 项通过，其中本轮新增 68 项 |
| 其中：0007–0011 → 0012 的 SQLite/PostgreSQL 迁移专项 | 10 项通过；旧行保留、实际运行、有损降级拒绝 |
| 其中：PostgreSQL 并发、证据竞争、在途旧租约回滚 | 3 项通过 |
| 其中：实际 Celery prefork/Beat + Redis + PostgreSQL | 1 项通过；sweep 恢复未派发运行并生成双报告 |
| CVSS 独立参考库交叉实验 | 2,592 个基础组合 + 1,000 个时间/环境组合一致，非模型调用 |
| 前端 vue-tsc / Vite 构建 | 通过 |
| 根 Compose 与 application/storage overlays | config --quiet 通过，没有启动平台服务 |
| 应用安装、管理与打包脚本 | bash -n 通过 |
| V1/V2/Gateway/人工状态依赖检查 | 通过 |
| pip check / git diff --check | 通过，无新增运行依赖 |

各“其中”行已包含于 319 项，不能相加重复计算。全量回归有 281 条 Starlette/AnyIO 和 Tree-sitter 的依赖弃用警告，没有通过跳过核心测试消除失败。

Cloud 本轮原始日志：`/tmp/sn0w1e-v2-r7-final.log`、`/tmp/sn0w1e-v2-r7-frontend-final.log`、`/tmp/sn0w1e-v2-r7-boundaries-final.log`。专项另有 `/tmp/sn0w1e-audit-migration.log`、`/tmp/sn0w1e-audit-postgres.log`、`/tmp/sn0w1e-audit-celery.log`。最终完整运行包含这些场景，并在全部修正后再次通过。

```bash
cd backend
# 以下两个 URL 必须指向本次创建的可丢弃测试服务，不能使用部署数据库。
AUDIT_V2_R7_TEST_DATABASE_URL='<disposable PostgreSQL URL>' \
AUDIT_V2_R7_REDIS_URL='<disposable Redis URL>' \
.venv/bin/python -m pytest -q

.venv/bin/python ../scripts/check-agent-v2-boundaries.py
.venv/bin/python -m pip check
cd ../frontend
npm run build
```

迁移专项：`tests/agent_v2/test_audit_migration.py`。PostgreSQL 并发专项：`test_audit_postgres.py`。实际队列：`test_audit_celery.py`。参考库没有加入 pyproject/npm 依赖；正常部署不需要安装它。

## 质量证据的边界

实际 OpenAI 传输 Adapter 使用 httpx.MockTransport 验证，并未调用用户内网模型；模拟和协议夹具的漏洞判断均是测试数据。**不能据此声称 GLM 的真实漏洞检出率、误报率或上下文推理质量已经达标。** 当前提供真实模型入口和只读质量评估接口，后续应以授权项目和人工真值做模型质量验收。

另用独立 cvss==3.4 库检查全部 2,592 种基础指标组合和 1,000 组时间/环境组合，一致；100 组预期值保留在 fixtures/cvss31-reference.json。该实验不是 3,592 次模型调用。

执行完成仅表示本轮流程结束；报告仍保留 needs_context、未解析调用、不可读文件、排除、预算、模型错误和人工待审核。基础覆盖完成不等于“项目没有漏洞”。外部模型请求不具备恰好一次语义；当前提交后的轮次可恢复，未提交的在途轮次可能重发。

本轮测试服务使用独立名称、标签、临时数据和本机随机端口，仅清理本次创建的容器，不操作用户机器或共享 Docker daemon 的全局配置。
