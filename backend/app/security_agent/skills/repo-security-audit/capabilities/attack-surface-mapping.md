# Attack Surface Mapping

## Objective

形成统一攻击面地图。

## Procedure

将 Phase 1 的所有接口和 Phase 2 识别的不可信输入关联。

每个攻击面记录：

- surface_id
- interface_id
- component_id
- attacker_types
- input_sources
- trust_boundary
- sensitive_resources
- declared_security_controls
- risk_level
- evidence_ids

攻击面包括：

- 网络接口
- 管理接口
- 内部服务接口
- 本地进程接口
- IPC
- 内核 API
- 消息消费者
- 插件接口
- CLI
- Public / Exported API

输出完整攻击面清单。
