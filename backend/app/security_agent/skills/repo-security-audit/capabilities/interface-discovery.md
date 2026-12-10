# Interface Discovery

## Objective

发现项目对外或跨组件暴露的接口。

## Interface Types

- REST
- GraphQL
- RPC
- gRPC
- WebSocket
- IPC
- Unix Socket
- Named Pipe
- CLI
- Plugin API
- Exported API
- Kernel API

## Procedure

1. 使用框架元数据解析器。
2. 识别路由注册。
3. 识别接口注解。
4. 识别协议定义。
5. 识别导出符号。
6. 识别消息消费者和生产者声明。
7. 识别管理接口。
8. 记录接口所属组件。

## Output

每个接口记录：

- interface_id
- interface_type
- component_id
- method
- path_or_symbol
- declared_auth_metadata
- listener
- evidence_source
- confidence

不分析接口函数体。
