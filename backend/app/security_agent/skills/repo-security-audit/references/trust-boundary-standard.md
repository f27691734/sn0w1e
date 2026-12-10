# Trust Boundary Standard

威胁建模必须识别：

1. 外部网络边界。
2. 用户身份边界。
3. 角色和权限边界。
4. 租户边界。
5. 服务间信任边界。
6. 进程边界。
7. IPC 边界。
8. 内核与用户空间边界。
9. 文件系统边界。
10. 数据库边界。
11. 消息系统边界。
12. 第三方组件边界。

每个边界必须记录：

- boundary_id
- source_component
- target_component
- communication_type
- trust_level
- security_control
- evidence_ids
- assumptions
- unknowns

不得仅凭架构名称推断存在有效安全控制。
