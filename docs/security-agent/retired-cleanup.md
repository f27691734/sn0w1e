# 旧实现清理与验收

日期：2026-12-11。用户最新决策为清理旧代码和废弃代码，覆盖此前“暂时保留旧 Agent 回退”的实施安排。本批不实现 Phase 2，不进行生产部署，不清空业务数据库。

## 已删除

- `backend/app/agent`：V1 LangGraph、State、Prompt、候选工具、API、Worker、旧审核输出。
- `backend/app/agent_v2`：旧 V2 R0–R7 工作流、调度/调查/挑战/误报反思/结果展示/报告业务逻辑和模型工具。
- `backend/app/verification`、verification 配置目录及演示 Harness：旧动态验证的 API、Worker、运行脚本和前端面板。
- 旧引擎分发、V1/V2 切换开关、回退和专用部署脚本、旧 Worker 注册和定时任务。
- 旧 Vue Agent/验证面板、旧 API 客户端、旧进度辅助脚本及专用废弃测试。
- 过期阶段升级教程、旧 V2 开发文档及发布工作流中的过时标题/引用。
- 通用 LLM Adapter 中仅供旧候选调查使用的 MockAdapter/get_adapter；OpenAI 传输和通用协议结构保留。

旧源码仅可从 Git 历史恢复；当前运行目录和新应用包不保留旧模块副本。没有删除其他工作区中的未提交修改。

## 保留的必要能力

app.analysis、app.context、app.llm、项目/上传/快照、Finding/人工审核、通用报告存储与渲染，以及 PostgreSQL/Redis/Celery 和离线更新机制。

静态规则扫描保留为独立 API/工具能力，不再作为前端 AI 新建任务的前置。新 Agent 唯一运行核心为 app.security_agent，目前完成到 Phase 1；后续阶段没有提前开发。

历史数据库定义集中到 `app/persistence/retired_schema.py`，仅注册历史表结构，不含旧 Agent 工作流、API、工具、模型调用或任务入口。这样既有 Alembic 历史可继续升级，autogenerate 不会建议 DROP 老表。没有新增表、没有修改历史迁移或删除数据；这是历史数据结构保留，不是旧 Agent 回退。历史报告的已存储文件、发现及人工审核不变。

## 当前入口和部署

- 新建页面直接 POST `/api/v1/security-agent/uploads`，进入当前信息收集。
- 任务列表显示当前 Operation；详情提供状态、分批计数、暂停/继续/取消、产物和显式开启的模型对话。
- 页面明确提示：信息收集完成不代表安全审计完成。真实模型与模拟模式分开。
- 旧 Agent、V2 和验证 API 返回 404；旧任务没有消费者，不会被新 Worker 重新启动。
- Compose 只包含 frontend、backend、agent-worker、scanner-worker、postgres、redis。agent-worker 直接运行独立 security-agent 队列，scanner-worker 处理 scanner/reports。
- 新应用安装器整体替换 application，避免只覆盖新文件后遗留旧模块；发现旧引擎/验证覆盖文件和旧服务布局时，在停容器前拒绝继续，要求新完整运行包。
- 没有对用户服务器执行部署、停止容器、删除卷、清理数据库或全局 Docker 操作。

## 验证

- 隔离解释器下完整后端：**237 passed**，116.98 秒，无失败、无跳过。配置真实一次性 PostgreSQL/Redis，执行 Worker 与迁移测试。
- 新增旧模块/路由/任务不可达检查，历史任务不能阻塞新报告，也不能覆盖人工确认。
- SQLite 和 PostgreSQL：从 0012 写入 V1/V2/验证历史及人工数据，升级 head 并运行 alembic check；原记录逐项不变，无 Schema 漂移。
- 原有 LLM 错误状态、重定向、截断、非法 URL 与超时测试迁移到 test_llm_transport.py；没有为让测试通过而删除这些通用安全检查。
- Vue TypeScript 检查与 Vite 构建通过。
- 真实 Chromium → 实际 FastAPI → 实际 Celery Worker / PostgreSQL / Redis：上传合成 ZIP，显式模拟模式，完成 Phase 1 并读取实际产物。没有静态前置 POST，也没有旧 API 请求或页面异常。
- Compose 基础及 application/storage 覆盖配置通过；Shell/Python 脚本语法检查通过。
- 实际应用包构建通过，确认不含 agent / agent_v2 / verification 目录或旧部署辅助包。
- 后端 Docker 镜像构建通过；安装后的只读、无网络容器中再次确认没有旧模块、旧 API 路由和旧任务注册。
- `check-retired-code.py` 与 `check-security-agent-boundaries.py` 均通过。

较先前测试数减少，原因是已删除实现的专属测试同时退役。Context Engine、静态分析、通用报告、人工审核和新 Agent 测试保留；新增退役隔离和历史数据保护覆盖。测试没有用 skip 绕过核心失败。

测试过程中发现共享开发 venv 的旧 editable 安装会回落到另一工作区；改用独立解释器及当前源码验证，未修改该工作区。隔离环境随后补齐了 Semgrep 控制台入口，完整静态扫描测试也已执行通过。没有通过放宽模块断言或跳过 Semgrep 来掩盖问题。

真实内部模型语义质量仍待内网验收；浏览器/Worker 合成模拟只验证工程链路，不代表漏洞发现能力。下一批仍是 Phase 2，需单独批准。
