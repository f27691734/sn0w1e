# Phase 1 — Information Collection

## 1. Objective

建立代码仓库的基础项目画像和资产清单。

本阶段只进行信息收集。

禁止读取普通业务函数体。

禁止分析函数调用链。

禁止执行漏洞判断。

## 2. Input

- repository_snapshot
- project_id
- scan_id
- repository_metadata
- optional_git_history

## 3. Strict Boundary

允许读取：

- 文件名
- 文件路径
- 文件后缀
- 目录结构
- 依赖清单
- 构建配置
- 部署配置
- 路由声明
- 接口注解
- 监听配置
- Git 元数据和 Diff 文件路径

禁止：

- 普通业务函数体读取
- 函数调用分析
- Source/Sink 数据流分析
- 漏洞判断
- 安全结论推断

路由和注解解析只能通过受限元数据解析器完成。

## 4. Working Procedure

### Step 1: Repository Inventory

枚举所有纳入范围的文件。

识别：

- 源代码
- 配置
- 文档
- 依赖
- 构建文件
- 部署文件
- 测试文件
- 生成文件
- 第三方代码

为每个文件分配稳定 File ID。

### Step 2: Language Detection

识别：

- Python
- Java
- C
- C++
- Go
- Other

记录语言识别依据。

### Step 3: Framework Detection

识别框架：

Python:
- FastAPI
- Django
- Flask

Java:
- Spring
- Spring Boot
- Spring Security
- MyBatis
- Hibernate

C/C++:
- CMake
- Make
- Meson
- 常见框架和库

Go:
- Gin
- Echo
- Fiber
- net/http

不确定时记录 unknown。

### Step 4: Component Mapping

识别：

- 模块
- 服务
- 包
- 组件
- 依赖边界
- 构建单元

### Step 5: Interface Discovery

收集：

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
- Public / Exported API
- Kernel-facing API

记录接口定义来源。

### Step 6: Deployment Discovery

识别：

- 监听地址
- 端口
- 进程配置
- 容器配置
- Kubernetes 配置
- 管理端口
- Metrics
- Debug 配置
- 数据库配置
- 消息系统配置

### Step 7: Git Intelligence

存在 .git 时：

- 获取全部可用 Commit 历史。
- 提取 Commit Message。
- 提取作者和时间。
- 提取变更文件。
- 分析安全敏感 Diff。
- 识别历史安全修复。
- 标记高频变更文件。

不访问远程仓库。

不执行 hooks。

不执行构建脚本。

不读取普通函数体。

如果历史不完整，明确记录。

### Step 8: Project Profile

综合前述信息生成项目画像。

区分：

- confirmed facts
- inferred information
- unknown information

不得将推测写成事实。

## 5. Output Artifacts

必须生成：

1. project-profile.md
2. component-map.md
3. interface-inventory.md
4. git-history-summary.md
5. file-inventory.md

文件名由 Artifact Contract 固定。

## 6. Completion Criteria

- 纳入范围文件完成枚举。
- 文件清单完整。
- 语言识别结果有依据。
- 项目类型有依据。
- 接口信息有来源。
- Git 可用性明确。
- 输出文件符合契约。
- 未知项明确记录。

本阶段禁止生成漏洞结论。

## Authorized Resources

- [capabilities/project-type-identification.md](../capabilities/project-type-identification.md)
- [capabilities/component-mapping.md](../capabilities/component-mapping.md)
- [capabilities/interface-discovery.md](../capabilities/interface-discovery.md)
- [capabilities/deployment-discovery.md](../capabilities/deployment-discovery.md)
- [capabilities/git-history-analysis.md](../capabilities/git-history-analysis.md)
- [capabilities/file-inventory.md](../capabilities/file-inventory.md)
- [references/global-audit-principles.md](../references/global-audit-principles.md)
- [references/evidence-standard.md](../references/evidence-standard.md)
- [references/audit-safety-boundary.md](../references/audit-safety-boundary.md)
- [templates/project-profile-template.md](../templates/project-profile-template.md)
- [templates/component-map-template.md](../templates/component-map-template.md)
- [templates/interface-inventory-template.md](../templates/interface-inventory-template.md)
