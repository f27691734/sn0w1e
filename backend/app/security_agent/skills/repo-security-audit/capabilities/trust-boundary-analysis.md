# Trust Boundary Analysis

## Objective

识别组件之间的信任关系。

## Procedure

分析：

- 网络边界
- 进程边界
- 服务边界
- 用户身份边界
- 租户边界
- 文件系统边界
- 内核边界
- 数据库边界
- 消息系统边界

每个边界记录：

- boundary_id
- source
- target
- communication_type
- trust_level
- security_control
- evidence_ids
- unknowns

不要仅凭组件名称推断存在安全隔离。
