# Security Control Analysis

## Objective

分析认证、授权、过滤和其他安全控制是否真正保护敏感操作。

## Controls

- Authentication
- Authorization
- Filter
- Interceptor
- AOP
- Gateway
- Middleware
- Tenant Context
- Permission Annotation
- Message Authentication
- Integrity Validation

## Procedure

1. 定位安全控制定义。
2. 检查注册位置。
3. 检查生效范围。
4. 检查执行顺序。
5. 检查调用路径。
6. 检查自调用和内部调用。
7. 检查异步上下文传播。
8. 检查是否存在绕过路径。

## Result

- effective
- partially_effective
- ineffective
- unknown

必须有证据。
