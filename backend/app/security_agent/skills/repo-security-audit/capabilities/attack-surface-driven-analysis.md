# Attack Surface Driven Analysis

## Objective

从 Phase 2 确认的攻击面出发，向下追踪敏感操作。

## Procedure

1. 读取 Attack Surface。
2. 获取入口声明和对应函数。
3. 读取入口函数体。
4. 识别输入参数。
5. 追踪参数传递。
6. 查询调用者和被调用者。
7. 检查权限校验。
8. 检查参数校验。
9. 识别敏感操作。
10. 形成可能的攻击路径。

## Analysis Requirements

必须检查：

- 用户身份
- 权限主体
- 租户上下文
- 参数来源
- 数据传播
- 安全控制
- 资源归属

## Output

每个调查记录：

- surface_id
- entry_function
- input_sources
- call_path
- sensitive_operations
- security_controls
- evidence_ids
- unresolved_paths
