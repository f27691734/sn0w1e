# Project Type Identification

## Objective

识别仓库属于哪种软件项目。

## Procedure

1. 检查依赖清单。
2. 检查构建配置。
3. 检查框架配置。
4. 检查入口声明。
5. 识别主要运行模式。
6. 识别项目语言组合。

## Supported Project Types

- Web Backend
- Web Frontend
- CLI
- SDK
- Library
- Protocol Stack
- Parser
- Daemon
- System Service
- Kernel Module
- Driver
- Plugin
- Message Consumer
- Distributed Service

## Output

记录：

- project_type
- languages
- frameworks
- build_system
- runtime_type
- evidence_sources
- confidence
- unknowns

禁止读取普通业务函数体。
