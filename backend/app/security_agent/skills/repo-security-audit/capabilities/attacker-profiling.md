# Attacker Profiling

## Objective

定义项目中的潜在攻击主体。

## Procedure

结合 Project Profile 和 Interface Inventory 识别：

1. External Unauthenticated User
2. Authenticated User
3. Low Privilege User
4. Administrator
5. Local Unprivileged User
6. Internal Service
7. IPC Caller
8. Kernel API Consumer
9. Message Producer
10. Third-party Component

## Analysis

每个主体记录：

- identity
- privilege_level
- accessible_interfaces
- accessible_resources
- controllable_inputs
- trust_level
- evidence
- assumptions

仅记录实际适用的攻击者。

未知权限关系标记为 unknown。
