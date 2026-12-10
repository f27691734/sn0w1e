# R0 验收报告

本页是 R0 阶段的验收记录；当前代码已扩展 R1，新增能力和测试见 [R1 报告](r1.md)。用户确认本地尚未安装 R0。

## 范围

交付独立 V2 基础框架、统一状态和结构化契约、程序证据、Execution Event、Gateway 边界与本地 Mock 闭环。没有实施 R1 或后续阶段，没有生产部署，没有切换默认入口。

## 代码与数据边界

- V1 Agent 文件未修改；前端未修改；现有 API 路径和响应契约未修改。
- 基础系统仅在 main.py 注册默认关闭的 V2 原生路由，在 Alembic env.py 注册独立模型。
- V2 不使用 V1 Investigation、RepositoryTools、AgentState、Prompt、候选逻辑、运行表或结果服务。
- 仅通过 Gateways 访问审查过的源代码和模型协议能力。API/CLI 是数据库和存储依赖的组装入口。
- 未导入 Finding 或 FindingReview，不发布发现，不更新人工裁决。
- 仅新增 agent_v2_runs、agent_v2_evidence、agent_v2_events 三表。
- 所有阶段输出经 Pydantic 校验，并检查运行、快照、阶段、模拟标识和证据归属。
- 证据定位由程序生成；源文件内容、窗口字节数、摘要、同快照和同运行约束均校验。
- 记录 Gateway 请求/返回/失败及安全错误码，不记录异常原文或模型凭据。

## 验收项目

| 项目 | 对应测试 |
| --- | --- |
| 状态转换、终态保护、预算和版本约束 | tests/agent_v2/test_contracts.py |
| 不接受真实执行、V1 参数、模型位置、人工状态字段 | test_contracts.py |
| 无静态候选的独立模拟、明确模拟标签 | test_runtime.py |
| 伪造证据/运行/快照/阶段、无效 JSON、安全失败记录 | test_runtime.py |
| 程序证据保留原始 UTF-8 与空白、去重、跨运行拒绝 | test_runtime.py |
| 源码和存储证据篡改拒绝 | test_runtime.py |
| 默认关闭、原生接口、分页事件、V1 配置入口保持可用 | test_api.py |
| 静态正反向依赖与动态绕过检查 | test_boundaries.py、scripts/check-agent-v2-boundaries.py |
| 新进程禁止所有 V1 Agent 导入，V2 CLI 仍完成证据模拟 | test_boundaries.py |
| 0007 → 0008 → 0007 → 0008、全旧表逐行保留、模型一致性 | test_migration.py |

迁移样本包含 V1 运行、assessment、事件、trace、人工确认发现、审核历史、原始证据、审计日志和旧报告。新增存储在迁移后实际执行模拟；不是只检查建表成功。

## 执行结果

| 检查 | 结果 | 记录 |
| --- | --- | --- |
| 后端全量 pytest（包含旧业务、V1、扫描、报告、验证与 R0） | 177 passed | /tmp/sn0w1e-v2-r0-final-tests.log |
| R0 专项 pytest | 37 passed | /tmp/sn0w1e-v2-r0-unit-final.log |
| SQLite + PostgreSQL 17 增量迁移专项 | 2 passed | /tmp/sn0w1e-v2-r0-postgres-final.log |
| 静态架构依赖检查 | PASS | /tmp/sn0w1e-v2-r0-boundaries.log |
| 禁止 V1 全包导入的新进程 CLI 测试 | PASS，包含在 R0 专项中 | test_boundaries.py |
| Alembic check | SQLite/PostgreSQL 均通过，包含在迁移测试中 | test_migration.py |
| Python 依赖一致性 | pip check 通过，无新增运行依赖 | 本轮终端输出 |
| git diff --check | 通过 | 本轮终端输出 |

全量测试包含 37 项 R0 测试与 140 项已有测试。现有 Starlette/AnyIO、Tree-sitter 弃用警告共 157 条，不影响通过，未屏蔽警告或跳过核心测试。

PostgreSQL 使用单独创建的临时容器和空白测试数据库，未连接业务数据库、未重启现有服务；测试结束后删除该测试容器。其数据使用 tmpfs，没有创建持久数据卷。没有修改共享 Docker 配置。

以上日志是本次工作区的验收记录，不属于部署包。前端没有改动，本阶段没有执行前端构建、生产部署或默认入口切换。

## 限制与停止点

R0 Mock 不代表安全审计，完成状态不计全量代码覆盖。Context、Scanner、Finding Publication、Report、Checkpoint 端口尚未绑定。没有生产异步调度、断点恢复、任务并发或独立调查工作流。事件与必要状态由本地调用事务提交，不声称 R7 可靠性。

保持 V1 默认与回退能力。后续只能在人工批准后进入 R1。
