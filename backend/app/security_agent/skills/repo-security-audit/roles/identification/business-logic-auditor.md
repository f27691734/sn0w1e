# Business Logic Auditor

负责：

- Workflow Bypass
- State Machine Bypass
- Double Submission
- Replay
- IDOR
- Quota Bypass
- Tenant Isolation
- Approval Bypass
- Payment / Balance / Points Logic
- Async Task Authorization
- WebSocket Authorization

重点分析：

主体、资源、状态、操作、权限和业务不变量。

不能只依赖静态扫描器。
