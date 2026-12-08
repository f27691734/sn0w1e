# 系统架构

Phase 1 采用模块化单体。API、扫描 Worker、Agent Worker 独立运行，共用 Python 包。PostgreSQL 保存业务状态，Redis 保存 Celery 队列。扫描 Worker 以只读方式挂载上传卷。

| 模块 | 职责及依赖 |
| --- | --- |
| FastAPI / schemas | HTTP、SSE、Pydantic 验证、统一响应，依赖存储和业务服务 |
| Storage | 分块保存 ZIP，以 UUID 命名，校验大小并原子发布 |
| Scan service | 创建项目、快照与任务，发布 Celery 消息，管理状态及审计记录 |
| Scanner Worker | 从 scanner 队列取任务，对 ZIP 进行有界读取，持久化发现、证据和事件 |
| Mock Scanner | 按后缀识别支持的语言，从显式演示标记生成发现 |
| Review service | 保存状态、备注和审核历史 |
| Dashboard | 聚合任务状态、发现类型、严重程度和每日任务量 |
| Vue / Nginx | 上传、任务、实时日志、发现、审核与统计 |
| Agent Worker | 独立 agent 队列，等待后续 LangGraph 阶段接入 |

任务状态为 `queued → running → completed/failed`。发布失败时记录失败并保留任务。Worker 使用数据库行锁协调重复投递，发现和完成状态同事务提交。ZIP 只在 Worker 中按成员读取，路径仅作为证据标识。API 和 Worker 不运行上传内容。开发版默认仅在宿主机环回地址发布前端端口。

Project、RepositorySnapshot、ScanJob、Finding、FindingEvidence、FindingReview 和 AuditLog 支持 Phase 1。CodeFile 和 SecurityRule 随代码分析加入，CodeSymbol 和 CodeRelation 随上下文引擎加入，Report 随报告模块加入。严重程度、置信度和审核状态分别保存。

## 后续数据实体

| 实体 | 预定关系和字段 |
| --- | --- |
| CodeFile | 属于 RepositorySnapshot，记录相对路径、语言、内容摘要及索引状态 |
| CodeSymbol | 属于 CodeFile，记录符号名称、类型、签名和代码范围 |
| CodeRelation | 关联两个 CodeSymbol，记录调用或引用类型和出现位置 |
| SecurityRule | 记录规则标识、版本、适用语言、规则类别和默认严重程度 |
| Report | 属于 ScanJob，记录格式、生成状态、生成时间和存储引用 |

Verification Engine 的扩展边界在扫描和审核流程之外。后续适配器接收已确认发现的引用、经授权的隔离环境引用及范围约束，并返回结构化状态、证据引用和审计事件。Phase 1 无验证任务、端点或权限。
