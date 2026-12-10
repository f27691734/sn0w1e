# Cross File Tracing

## Objective

建立跨文件和跨模块调用关系。

## Procedure

1. 定位当前函数。
2. 查询 callers。
3. 查询 callees。
4. 查询参数映射。
5. 查询符号引用。
6. 查询接口实现。
7. 追踪跨模块调用。
8. 检查异步调用。
9. 检查动态分派。
10. 记录未解析分支。

## Rules

每个调用关系必须来自实际解析或工具结果。

禁止仅凭函数名称相似推断调用关系。

对于多态和动态调用，必须标记解析精度。

## Output

- caller
- callee
- argument_mapping
- source_location
- target_location
- resolution_status
- evidence_ids
