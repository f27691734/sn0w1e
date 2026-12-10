# Sensitive Operation Analysis

## Objective

识别项目中的敏感操作类型。

## Categories

- Database Access
- File System Access
- Command Execution
- Network Communication
- Authentication
- Authorization
- Cryptography
- Dynamic Code Loading
- Memory Management
- Privileged Operations
- Resource Management
- State Mutation

## Output

每项记录：

- operation_id
- operation_type
- component
- affected_resource
- declared_entry_points
- required_privilege
- evidence_ids
- unknowns

本阶段只建立敏感操作地图，不确认漏洞。
