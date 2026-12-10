# Sink Driven Analysis

## Objective

从危险操作出发反向追踪可能的攻击入口。

## Sink Categories

- SQL Execution
- Command Execution
- File Read / Write
- Dynamic Loading
- Deserialization
- Network Requests
- Memory Operations
- Privileged Operations
- Sensitive Data Access

## Procedure

1. 搜索危险 API 和敏感操作。
2. 定位具体函数。
3. 读取完整函数体。
4. 查询所有调用者。
5. 追踪参数来源。
6. 识别用户可控输入。
7. 检查参数校验。
8. 检查安全处理。
9. 寻找可能入口。
10. 记录无法解析的路径。

## Important

危险 API 不直接等于漏洞。

必须调查攻击者控制能力和安全边界。

## Output

Sink、Callers、Input Sources、Entry Candidates、Evidence。
