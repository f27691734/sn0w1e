# Agent 完整对话追踪

AI 审计表单新增默认关闭的“记录完整对话”开关。开启后只影响此次新任务；已完成的旧任务无法补录。记录保存在本部署 PostgreSQL 中，沿用本项目 data/postgres 数据盘挂载，不使用外部调试服务。

## 内网更新

没有新增运行依赖，复用当前镜像，下载同一 Release 的 ai-security-audit-application.tar.gz 和同名 .sha256 文件。备份本项目数据库并等待当前任务结束后，在部署根目录执行，每一步成功后再继续：

```bash
cd /data_disk/w00918904/sn0w1e
sha256sum -c ai-security-audit-application.tar.gz.sha256
mkdir -p updates/agent-tracing
tar --same-permissions -xzf ai-security-audit-application.tar.gz -C updates/agent-tracing
bash updates/agent-tracing/application-update/install.sh "$PWD"
./manage.sh ps
```

安装器只重建本项目服务，保留 .env、compose.storage.yaml、模型参数、端口和数据目录，不修改共享 Docker 服务。API 自动执行 Alembic 0007，为旧 AgentRun 回填 trace_enabled=false 并创建 agent_traces；旧审计、审核和报告保留。

## 使用

1. 完成静态扫描，进入任务详情的 AI 审计区域。
2. 打开“记录完整对话”，再点击“启动 AI 审计”。每次任务保存自己的开关值。
3. 在该任务的“Agent 完整对话”区域展开各条记录。列表只加载元数据，展开时才加载具体内容；运行中自动刷新。
4. 可对照模型原始输出与“程序处理后的最终结果”，分析校验修正和证据降级。

记录内容：

| 类型 | 内容 |
| --- | --- |
| 模型请求 | 实际请求的 messages、tools、model、temperature、max_tokens、stream，以及启用时的 response_format |
| 模型原始响应 | HTTP 状态、响应正文、完成性与耗时；正文保留服务返回的 choices、tool_calls、usage 等字段 |
| 模型错误 | 脱敏后的错误信息；HTTP 错误、格式无效、超时和超限前已经发生的记录仍可查看 |
| 工具请求 | 工具名、调用 ID 与参数 |
| 工具返回 | 原始执行结果、实际回填消息、是否完整交给模型；预算拒收时分别展示两者 |
| 输出校验 | 是否接受、校验错误或接受后的输出 |
| 最终结果 | 程序处理后的 verdict、证据完整性和警告，与模型原始结论独立展示 |

Mock 或测试 Adapter 的记录标为 adapter 格式，保存传入参数和规范化输出，不伪装为真实 HTTP 响应。对话追踪不增加模型或工具调用，也不放宽 Agent 的执行和上下文预算。

## 脱敏、大小和失败语义

不记录 HTTP 请求头、Authorization、API Key 配置或环境变量。写入前替换当前模型凭据，并过滤认证、密码等敏感字段及 Bearer 字符串；JSON 文本中嵌套的敏感字段也处理。因此查看的是脱敏副本。记录仍可能包含完整代码片段和项目内容，应按内部审计资料管理。

单条记录最多 4 MiB，单次任务最多 32 MiB。达到限制会明确标记截断或停止保存，不以部分内容冒充完整记录。单条超限保存说明和有界前缀；总量达到上限后保留已有记录。模型 HTTP 响应仍受原有 2 MiB 限制，读取中超限/失败的正文标为不完整。

请求在调用前提交，响应在解析前提交，故失败任务可保留已发生的交互；尚未收到任何响应的网络失败不会凭空生成响应。开启时数据库记录失败会终止当前调查并显示错误，避免把缺失记录标为完整。最终程序结果与分析结论在同一事务中保存。

原有任务查询、日志和报告不返回完整追踪载荷。报告仍使用原有审核与分析结果，追踪通过独立接口按需读取；接口设置 Cache-Control: no-store。完整追踪保存在数据库，数据库备份会包含它；当前不自动删除追踪记录。

## API

启动请求 POST /api/v1/scans/{job_id}/agent-runs 增加 trace_enabled，缺省 false。开关不能追溯修改已创建任务。

- GET /api/v1/agent-runs/{run_id}/trace：元数据列表，支持 after 和 limit。
- GET /api/v1/agent-runs/{run_id}/trace/{entry_id}：读取该任务内指定记录，跨任务 ID 返回 404。

本次功能仅用于查看和调试 Agent 的实际交互，不实现断点续跑。
