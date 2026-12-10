# Business Logic Analysis

## Objective

分析无法单纯通过 Source/Sink 判断的业务逻辑漏洞。

## Focus

- Authentication
- Authorization
- IDOR
- Tenant Isolation
- Field-level Authorization
- Role Confusion
- Impersonation
- State Machine
- Approval Workflow
- Idempotency
- Replay
- Resource Ownership
- Async Task Permissions
- Message Authorization
- Quota and Rate Limits

## Analysis Model

主体 → 操作 → 资源 → 业务状态 → 权限约束。

## Procedure

1. 识别主体。
2. 识别操作。
3. 识别资源归属。
4. 识别业务状态。
5. 识别授权判断。
6. 检查所有执行路径。
7. 检查异步和跨服务调用。
8. 检查是否存在权限上下文丢失。
9. 形成安全假设。
10. 获取代码证据。

不强制使用 Source/Sink 模型。
