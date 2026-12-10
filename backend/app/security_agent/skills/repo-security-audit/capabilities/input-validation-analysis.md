# Input Validation Analysis

## Objective

检查不可信参数是否经过有效安全处理。

## Check

- Type Validation
- Length Validation
- Range Validation
- Format Validation
- Business Validation
- Tenant Validation
- Authorization
- Sanitization
- Parameterized Queries
- Safe API Usage

## Procedure

1. 找到输入定义。
2. 追踪参数传递。
3. 查找校验逻辑。
4. 确认校验是否覆盖实际使用路径。
5. 检查是否存在校验后重新修改参数。
6. 检查其他调用入口。
7. 判断校验是否适用于目标操作。

## Output

每个校验记录：

- validation_location
- validation_type
- validated_variable
- validation_condition
- downstream_usage
- effectiveness
- evidence_ids

effectiveness:

- effective
- ineffective
- partial
- unknown
