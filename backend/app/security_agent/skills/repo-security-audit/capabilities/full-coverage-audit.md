# Full Coverage Audit

## Objective

保证所有纳入范围的代码文件都完成基础安全审计。

## Procedure

1. 读取 File Inventory。
2. 检查文件当前状态。
3. 获取文件内容。
4. 分析语法结构。
5. 识别函数、类和模块。
6. 检查敏感操作。
7. 检查危险 API。
8. 运行适用的静态规则。
9. 进行基础语义审计。
10. 保存分析结果。

## Coverage Rules

不允许因风险低跳过文件。

文件无法分析时记录：

- failure_reason
- attempted_methods
- unsupported_features
- retry_status

## Completion

每个文件必须具有明确基础审计状态。

未完成不能标记为安全。
