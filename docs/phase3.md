# Phase 3 Repository Context Engine

新增五语言符号、引用、调用关系及 Source/Sink 数据依赖候选。上下文检索优先使用函数、类型和调用关系，依赖现有 Tree-sitter 语法包。

## 内网更新

已安装 Phase 2 时，下载对应 Release 的 ai-security-audit-application.tar.gz 和同名 .sha256 文件。在现有离线部署目录中执行以下命令。包含数据库迁移，升级前备份 PostgreSQL 和上传卷，等待当前扫描完成。

```bash
sha256sum -c ai-security-audit-application.tar.gz.sha256
mkdir phase3-upgrade
tar -xzf ai-security-audit-application.tar.gz -C phase3-upgrade
bash phase3-upgrade/application-update/install.sh "$PWD"
./manage.sh ps
```

安装器复用已配置的 Phase 2 运行镜像。API 启动时执行 Alembic 0003，新增 CodeSymbol、CodeRelation、DataFlow 和任务上下文状态。旧任务、发现、证据和审核记录保留。对旧任务重新发起静态扫描，可生成上下文索引。Mock 任务标记为 unavailable，旧静态任务标记为 not_indexed。

## 页面使用

新建静态扫描后，任务详情增加仓库上下文区域。搜索函数或类型并选择符号，可查看签名、调用与引用、解析状态和上下文代码。点击关系目标可继续查看相邻符号。漏洞详情会按漏洞代码位置定位所属函数，并显示落在该发现位置及类别上的数据流候选。

上下文默认 Token 预算 4096，扩展深度 1。使用“扩展上下文”可逐步增加调用图深度，最大为 3。预算为 UTF-8 字节数量的保守估算，适用于字节型分词器；接入内部模型时需要按模型分词器替换估算方法。响应中的 estimated_tokens 和 token_budget 约束 text 字段，结构化元数据另行返回。当前阶段没有调用模型。

## 索引和解析范围

- 使用 Tree-sitter 建立模块、类、结构体、接口、枚举、函数和方法的定义位置、签名、参数及父作用域。Python 标准 staticmethod/classmethod 和声明装饰器保留在代码范围内。
- 引用索引记录标识符出现位置、导入及赋值。函数和类型引用可关联到符号；局部变量出现位置用于依赖证据。
- Python 支持显式导入、别名、相对导入及作用域覆盖。Java 按包、类、声明类型和参数个数辅助解析。Go 使用 go.mod 和包目录解析导入。C/C++ 按作用域、命名空间和可见函数定义解析。
- 重名、相同参数个数的重载、动态表达式和名称覆盖保留候选或未解析状态。声明类型关系标记为 declared_type，表示需要核对运行时分派。
- Source/Sink/Sanitizer 标记来自本地 API 模式，支持常见 HTTP 输入、FastAPI/Flask 路由参数、环境与标准输入、数据库执行、Shell 命令、反序列化和危险内存复制。FastAPI/Flask 依赖参数按已识别的 Depends/Security 模式排除。
- 赋值、参数传递、返回值、条件分支、有限循环及已关联函数摘要用于构建数据依赖候选。源代码不会被执行。HTML、Shell 参数、路径规范化和数值转换等 Sanitizer 会保留其语境，供人工审核。
- 数据流以 approximate、requires_review 返回。分析受到语言动态特性、宏、反射、指针别名、动态装饰器、跨函数可变全局状态和完整异常控制流的限制。路径表示静态依赖候选，需要结合运行条件和 Sanitizer 适用语境判断漏洞。
- 当前阶段保留 CodeQL 和 AI Agent 为后续扩展。

## 检索及动态扩展 API

| API | 功能 |
| --- | --- |
| GET /api/v1/scans/{id}/symbols | 按 q、kind、file_path 搜索并分页 |
| GET /api/v1/scans/{id}/symbols/{symbol_id} | 获取符号及代码范围 |
| GET /api/v1/scans/{id}/relations | 按符号、方向、kind、安全标记分页查询 |
| GET /api/v1/scans/{id}/flows | 查询数据流候选，支持 symbol_id、finding_id |
| POST /api/v1/scans/{id}/context | 以符号或发现为锚点检索代码上下文 |

context 请求示例，symbol-id 替换为本任务中的符号 UUID。

```json
{
  "seed_symbol_ids": ["symbol-id"],
  "token_budget": 4096,
  "depth": 1,
  "include_callers": true,
  "include_callees": true
}
```

可用 finding_id 定位漏洞所在函数。增加 depth 或选择邻接符号可扩展上下文；exclude_symbol_ids 用于排除已完整获得的符号范围，片段截断时应继续检索该符号。focus_line 可定位单个种子符号中的其他代码行。响应包含代码、字节范围、行列、SHA256、选择原因和预算使用量。跨任务符号或发现会被拒绝。

检索优先返回种子函数，再返回调用方、被调用方和父类型/模块头。代码片段按字节范围去重，读取时校验文件 SHA256。源文件丢失、摘要不匹配或编码无法按 UTF-8 解码时返回 409，避免生成不匹配的代码证据。检索 Token 上界约束包含路径和符号头的完整 text，UTF-8 字符不会被截断。

## 资源限制

上下文索引最多 20000 个符号、50000 条关系，每文件最多遍历 100000 个 AST 节点和 100000 个中间表示节点，表达式/语句深度上限 64。上下文文件接纳阶段预算 40 秒，外层扫描任务沿用 180/210 秒超时。达到限制时保存已有索引并标记 partial。

数据流最多扩展 4 轮、每值 24 条来源、每路径 32 个关系、每函数 256 条 Sink 依赖、每轮 20000 条摘要依赖及 1000 条候选。递归和超限会给出覆盖警告。

检索每次最多访问 60 个符号、200 条调用关系，每片段最多 2000 行，Token 预算范围为 256 至 32000，源文件上限沿用 2 MiB。索引与发现同事务提交，重复消息的终态检查继续生效。

## 交付验证

后端 49 项测试通过，包含五语言跨文件数据依赖、导入别名与覆盖、重载歧义、参数绑定、分支返回、Sanitizer 语境、UTF-8 片段和同一行多个方法的漏洞锚点。迁移测试覆盖历史任务、证据和审核记录保留及降级。

前端 TypeScript 检查和 Vite 生产构建通过。使用真实 PostgreSQL、Redis、Celery 和已有 Phase 2 运行镜像完成应用包升级，数据库迁移到 0003，历史任务和审核状态保留，Compose 配置有效。浏览器完成 ZIP 上传、静态扫描、上下文检索与扩展、跨文件 Source/Sink 展示和人工确认流程。
