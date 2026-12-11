# Phase 3 验收报告

日期：2026-12-11。基线：Full Rewrite Specification V1.0，第六开发批次 / Phase 3。基于 Phase 2 的 4806494 继续开发，分支 `rewrite/security-agent-phase3-20261211`。本报告针对 Cloud 工程验收；没有部署用户服务器，没有运行真实内部模型，不把协议模拟当漏洞检出率。

## 已实现与代码依据

|要求|实际实现与门禁|验证|
|---|---|---|
|AI 直接启动|api.upload 默认 full_audit；advance_pipeline 自动通过前两阶段后进入第三阶段，不创建静态 ScanJob。|test_phase3_lifecycle 默认上传与三阶段 API；test_phase3_queue 实际独立 Worker。|
|阶段隔离|code_gateway.handoff 校验两份 Manifest、冻结 Profile/Threat Model；前两阶段工具不提供普通源码和调用图。|五语言 ORDINARY_BODY_CANARY 在 Phase 1/2 不进入模型，在 Phase 3 实际交付。|
|全量代码基础审计|AuditWorkspace.prepare 对冻结清单每个支持文件分配真实字节区间；accept_task 要求完整交付、15 类检查、角色/共享上下文和规则状态读取。|vendor 文件、无函数代码、五语言、UTF-8 缺口、100 Java 文件。|
|风险驱动深度调查|CodeGateway.collect 生成五类真实种子；accept_plan/finalize_plan 阻止降级高风险或遗漏种子，低风险基础任务不受影响。|高风险优先、低风险必须有延后理由、基础检查全保留；Semgrep 真实结果触发 rule。|
|主动调查|攻击面、Sink、组件业务逻辑与历史不依赖规则候选。|关闭 Semgrep 的完整流程及 E 用例；不是空候选即结束。|
|多轮专业工作流|phase3/execution.turn 调用独立 StageExecutor；ScopedLoader 在 Python 中执行角色白名单；record_step 要求新的工具读取。|每个深度任务至少三次模型调用、两次调查步骤；其他角色和未来阶段资源被拒绝。|
|双向路径及控制分析|tools.relations/flows/controls 基于实际 AST/ContextBuilder 关系、参数表达式映射及源码窗口。|Controller→Service、callers/callees、真实调用边、近似数据流；未解析部分保留。|
|统一证据|EvidenceStore.issue/get/narrow/verified：程序位置、快照/文件/载荷哈希、实际交付与重读；元数据只能作背景。|虚构 UUID/行号/代码、跨范围、被修改 ZIP/证据、截断未交付全部拒绝；结构化 CoverageGap 保留原因、影响、可重试性与状态。|
|结构化候选|findings.construct 仅接受有调查记录的真实代码引用；中文标题/总结/影响/修复；支持/反驳/背景证据关系，保留假设。|禁止模型填路径/行号/代码/审核状态/分数；没有入口不冒充远程漏洞，显式非安全结果拒绝。|
|CVSS 3.1|cvss.calculate 用 Decimal 计算八指标 Base Score；模型逐项给理由，不直接填分数。|七个参考向量、非法指标、没有网络入口不接受网络向量；模拟候选7.1由程序算出。|
|人工权限|候选仅在 AuditState 和调查包中保存，不直接创建旧 Finding/Review，不更改人工状态。|A–E 流程核对 ScanJob/Finding/FindingReview 未写入；架构依赖检查。|
|失败与恢复|JSON Checkpoint、数据库租约与 fencing；局部失败继续其他任务；精确重试保留成功结果和全局预算。|暂停恢复、输出错误、明确缺口收尾、PG 取消/过期 Worker 回滚、实际 Celery/Redis 链路。|
|实际产物|程序生成完整覆盖/候选台账，LLM 写计划、索引和总结；validate_completion 联合五文件契约与结构数据。|第三阶段五份、整条链十五份实际 Markdown；完整 Manifest，不进入未来阶段。|
|轻量持久化|0017 只增加实际使用的 WorkItem.audit_state，继续使用五张表；没有占位表。|SQLite / PostgreSQL 0016→0017、alembic check、原有记录原样保存、有审计数据拒绝降级。|
|界面可读性|NewScan 直接 AI；Operation 展示文件/字节/深度任务、中文候选标题/摘要/代码/CVSS/未知项；候选置于产物列表前。|Chromium 浏览器实际渲染和 API 联调；没有浏览器异常或 HTTP 错误。|

## A–E 与规模测试的含义

夹具在 fixtures/ae，每组 Controller、Service、auth、db 四文件。A 拼接 SQL，B 参数化查询，C 仅类型检查仍拼接，D 无可达声明入口，E 关闭辅助扫描。原生协议覆盖 A–E，JSON actions 另外覆盖 A；代码证据来自真实工具读取。

这些自动测试使用 test-only response oracle，不是语言模型安全推理。生产 simulation 不生成候选，所有语义判断保持模拟/未知。不得据此声称真实模型能够区分 A–E。

100 个简单 Java 文件的完整模拟流程实际产生 100 个完成的基础任务与两个深度任务，100/100 文件和全部字节经过程序交付及结构化审阅门禁。使用显式 context_bytes=256000、max_iterations=128、全局4096次上限；实际累计1060次模拟模型调用，包含前两阶段。该次数是协议模拟数据，不是内网扫描速度预测，也不等于默认128000字节预算能处理任意百文件仓库。

规模测试促成 Phase 2 主会话汇总前的原文归档和同 Session 结构化续接；读取凭据及累计预算保留。Phase 3 同样使用此机制，不把所有子任务对话拼入主会话。未达预算时不自动提高预算或跳过文件。

## 最终执行结果

|检查|实际结果|
|---|---|
|完整后端回归（含 PostgreSQL / Redis 集成）|300 passed，0 failed，0 skipped，675.14 秒。|
|入口绑定补强后的证据/候选回归|26 passed；包含新增路径起点绑定测试、A–E 和两种协议。百文件测试已在完整回归中执行，此次不重复。|
|CVSS 评分与严重度补测|7 passed；0.0 对应 none，其余边界按 CVSS 3.1 分级。|
|迁移|SQLite 与真实 PostgreSQL 的 0016→0017、alembic check、旧数据保留及拒绝破坏性降级全部通过。|
|前端|vue-tsc 与 Vite 生产构建通过。|
|架构|check-security-agent-boundaries.py 通过；本批生产模块及测试的 Ruff F 检查通过。|
|部署配置|Docker Compose 配置及打包/安装/管理脚本 bash -n 通过；没有运行用户部署。|
|运行镜像|构建通过；非 root、禁网容器完整模拟三阶段，3 个工作项、15 份产物。|
|浏览器|中文候选/程序代码/CVSS/产物查看通过；实际 ZIP 上传经独立 Redis/Celery 完成三阶段，4/4 文件、584/584 字节，模拟明确、0 个伪造发现，无浏览器或 HTTP 错误。|
|真实内部模型|未执行；提供强制真实模型的内网 A–E 验收脚本。|

完整回归与补测共覆盖当前 301 个不同后端用例；没有通过跳过数据库、队列或规模测试获得通过结果。测试仍产生依赖接口弃用警告（如 Tree-sitter timeout_micros），不影响本次通过结果，未以此跳过测试。

## 复现命令

独立开发服务启动 PostgreSQL 17 和 Redis 7，再设置仅用于测试的 URL：

```bash
cd backend
export SECURITY_AGENT_TEST_DATABASE_URL='<独立测试 PostgreSQL URL>'
export SECURITY_AGENT_TEST_REDIS_URL='<独立测试 Redis URL>'
python -m pytest -q --disable-warnings --junitxml=/tmp/security-agent-phase3.xml
cd ..
python scripts/check-security-agent-boundaries.py
cd frontend
npm ci
npm run build
```

```bash
# 从仓库根目录，已填写开发用 .env。
docker compose config --quiet
bash -n scripts/package-application.sh scripts/install-application.sh scripts/manage-deployment.sh
bash scripts/package-application.sh /tmp/security-agent-phase3-new-package
cd /tmp/security-agent-phase3-new-package/application-update
sha256sum -c SHA256SUMS
```

Dockerfile 构建使用现有依赖和系统 CA；非 root、禁网容器内运行模拟全链路，三个 WorkItem、十五份产物，最终 phase_3_completed。应用包校验 SHA256、文件权限与 working_tree/content hash，不能用旧提交号冒充工作区构建。

## 未完成的验收及保留限制

1. **真实内部模型质量未验收**：Cloud 无公司模型访问与凭据。内网必须运行 `scripts/test-security-agent-ae.py`；每组有独立检查、回执、任务与产物，任一不满足退出非零。步骤见 phase-3.md。不能将这里的协议测试改名为真实模型测试。
2. CodeQL 尚无底层 Adapter，返回 unsupported；真实 Semgrep 已作为辅助工具验证，不伪装 CodeQL 结果。
3. 调用关系/数据流是现有底层可证明的结构与近似分析；动态分派、异步、IPC、反射及复杂框架绑定不保证解析，未知与未解析必须保留。控制语义是否准确仍依赖真实模型和人工复核。
4. 单文件2 MiB、上下文/活动时间/任务/证据等有界。非 UTF-8、解析和资源失败不得吞掉；带缺口完成单独标记。没有承诺无限规模或生产吞吐。
5. Operation 内按优先级串行；并发 Worker 支持不同 Operation，不声称已实现同项目并行调查。
6. 本批是 Phase 3 候选，未做正式 Finding 发布、Challenge Review、False Positive Reflection、最终双报告、动态验证或利用。没有更改现有人工审核权限。

Phase 3 之后停止，等待下一步指示。用户内网安装尚未更新。
