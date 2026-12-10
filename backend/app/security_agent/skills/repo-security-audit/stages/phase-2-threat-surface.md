# Phase 2 — Threat Surface Analysis

## 1. Objective

根据 Phase 1 的 Project Profile、Component Map、Interface Inventory 和 File Inventory，建立项目威胁模型。

本阶段需要理解：

- 谁可以访问系统？
- 攻击者能够控制什么？
- 输入从哪里进入？
- 哪些组件处于不同信任等级？
- 哪些操作涉及敏感资源？
- 哪些安全控制保护这些操作？
- 哪些攻击路径值得优先调查？

## 2. Required Inputs

必须读取并验证 Phase 1 的产物：

- project-profile.md
- component-map.md
- interface-inventory.md
- git-history-summary.md
- file-inventory.md

## 3. Attacker Profiling

识别：

- External Unauthenticated User
- Authenticated User
- Low Privilege User
- Administrator
- Local Unprivileged User
- Internal Service
- IPC Caller
- Kernel API Consumer
- Message Producer
- Message Consumer
- Third-party Component

根据实际项目选择适用角色。

不得假设所有项目都是 Web 应用。

## 4. Untrusted Input Analysis

识别：

- HTTP Parameters
- Request Body
- Headers
- Cookies
- Uploaded Files
- Message Payload
- IPC Input
- CLI Arguments
- Environment Variables
- Database Content
- Configuration Files
- Third-party Data
- Document Ingestion
- Plugin Input

本阶段可以识别输入入口，但不进行完整函数调用链分析。

## 5. Trust Boundary Analysis

识别：

- External Network Boundary
- Authentication Boundary
- Authorization Boundary
- Tenant Boundary
- Service Boundary
- Process Boundary
- IPC Boundary
- Kernel/User Boundary
- File System Boundary
- Database Boundary
- Message Broker Boundary
- Third-party Boundary

## 6. Sensitive Operation Analysis

识别：

- Database Write
- Database Query
- File Read / Write
- Command Execution
- Dynamic Loading
- Authentication
- Authorization
- Cryptographic Operations
- Memory Management
- Resource Allocation
- Privileged Operations
- Configuration Changes

## 7. Security Control Mapping

识别声明性安全控制：

- Authentication Middleware
- Authorization Middleware
- Filter
- Interceptor
- AOP
- API Gateway
- Input Validation Framework
- Tenant Context
- Message Authentication
- TLS / mTLS
- Integrity Check

当前阶段只建立控制地图和待验证假设。

不得直接断言控制一定有效。

## 8. Threat Scenario Analysis

建立攻击场景：

Attacker → Entry → Trust Boundary → Sensitive Operation → Potential Impact

每个场景必须包含：

- attacker
- entry_point
- controlled_input
- target_component
- sensitive_operation
- required_privilege
- security_controls
- potential_impact
- assumptions
- evidence_sources

## 9. Output Artifacts

必须生成：

1. attacker-profiles.md
2. trust-boundary-map.md
3. attack-surface-map.md
4. security-control-map.md
5. threat-scenarios.md

## 10. Completion Criteria

- 已知攻击者类型得到记录。
- 所有已收集接口进入攻击面评估。
- 不可信输入得到分类。
- 敏感操作得到记录。
- 信任边界得到记录。
- 安全控制及未知项明确记录。
- 所有产物通过契约校验。

不得在本阶段确认具体漏洞。

## Authorized Resources

- [capabilities/attacker-profiling.md](../capabilities/attacker-profiling.md)
- [capabilities/untrusted-input-analysis.md](../capabilities/untrusted-input-analysis.md)
- [capabilities/trust-boundary-analysis.md](../capabilities/trust-boundary-analysis.md)
- [capabilities/attack-surface-mapping.md](../capabilities/attack-surface-mapping.md)
- [capabilities/sensitive-operation-analysis.md](../capabilities/sensitive-operation-analysis.md)
- [capabilities/security-control-mapping.md](../capabilities/security-control-mapping.md)
- [capabilities/threat-scenario-analysis.md](../capabilities/threat-scenario-analysis.md)
- [references/global-audit-principles.md](../references/global-audit-principles.md)
- [references/evidence-standard.md](../references/evidence-standard.md)
- [references/audit-safety-boundary.md](../references/audit-safety-boundary.md)
- [references/trust-boundary-standard.md](../references/trust-boundary-standard.md)
- [templates/threat-surface-template.md](../templates/threat-surface-template.md)
