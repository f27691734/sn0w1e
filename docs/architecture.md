# 当前架构

```mermaid
flowchart LR
    Vue[Vue 业务界面] --> API[FastAPI]
    API --> Op[Security Agent Operation]
    Op --> Queue[security-agent 队列]
    Queue --> Worker[独立 Agent Worker]
    Worker --> Graph[LangGraph / 独立分批会话]
    Graph --> Gateway[受限 Gateways]
    Gateway --> Model[OpenAI 兼容 LLM Adapter]
    Gateway --> Meta[声明 / 配置 / 本地 Git 元数据]
    Gateway --> Foundation[成熟 AST / Context Engine / 代码证据]
    Graph --> Artifacts[Markdown / Manifest / Checkpoint]
    API --> Rules[独立规则扫描 API]
    Rules --> Scanner[Scanner Worker / reports 队列]
    Scanner --> Foundation[Tree-sitter / Semgrep / Context Engine]
    API --> Review[Finding / 人工审核 / 通用报告]
```

唯一 AI 核心是 app.security_agent。它不依赖 V1/V2 工作流、State、Prompt 或候选调查逻辑。新建任务直接进入信息收集，依次执行 Phase 1 信息收集、Phase 2 威胁面分析、Phase 3 全量基础审计与主动调查。阶段之间通过已校验结构化数据和实际产物传递，不共享对话；程序覆盖台账、真实代码证据与候选记录不等于漏洞已获人工确认。

API、Agent Worker、Scanner Worker 分开运行，使用 PostgreSQL、Redis、上传卷和报告卷。API 只派发长任务；工具权限、预算、证据来源、租约 fencing 和恢复由程序控制。

保留 app.analysis、app.context、app.llm 的通用能力，以及 Finding/人工审核、报告存储和渲染。静态工具是可独立使用的底层能力，不是新 AI 流程的必经前置。

app.persistence.retired_schema 仅注册历史表结构，供迁移和数据保留使用；不提供任何旧 Agent API、Worker、模型调用、验证器或发布逻辑。已有 Alembic 版本不改写历史，不 DROP 历史表。新代码没有旧引擎选择开关或回退入口。

当前不提供动态验证、PoC、自动利用、旧 Harness 或任意 Shell 工具。完整说明见 security-agent/phase-1.md、phase-2.md 和 phase-3.md。
