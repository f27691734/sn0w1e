# Phase 2 静态代码分析

新增 Tree-sitter 五语言解析、Semgrep CE 本地规则扫描、文件索引和统一 Finding。新任务默认静态扫描，仍可选择 Mock 演示模式。

## 从 Phase 1 内网部署升级

Phase 2 增加 Semgrep 和五种 Tree-sitter 语法包，需要导入一次新运行镜像。运行升级包包含后端运行镜像及配套应用包。

从对应 GitHub Release 下载 ai-security-audit-runtime-amd64.tar.gz 和同名 .sha256 文件，传入内网服务器。升级前等待当前扫描完成，并备份 PostgreSQL 和上传卷。在现有离线部署目录下，将包解压到独立目录：

```bash
sha256sum -c ai-security-audit-runtime-amd64.tar.gz.sha256
mkdir phase2-upgrade
tar -xzf ai-security-audit-runtime-amd64.tar.gz -C phase2-upgrade
bash phase2-upgrade/runtime-update/install.sh "$PWD"
```

安装器校验包内容、导入后端镜像，备份已有应用配置，替换应用包并重启 API、Scanner Worker、Agent Worker 和前端。API 启动时执行 Alembic 0002，旧任务归为 Mock，旧发现、证据和审核记录继续保留。原 .env、项目名和 compose.expose.yaml 会被加载。使用自定义项目名时通过 AUDIT_COMPOSE_PROJECT 指定。

完成后，在离线部署目录运行：

```bash
./manage.sh ps
./manage.sh logs --tail=100 backend scanner-worker
./manage.sh up --no-build --pull never -d --wait
```

后续普通代码更新继续安装小应用包。应用安装器会加载 compose.runtime.yaml 并检查当前配置的运行镜像依赖。

## 功能及范围

- 通过源文件后缀识别 Python、Java、C、C++、Go。混合项目含 C++ 后缀时，.h 文件按 C++ 解析。
- 从有限长度的 requirements.txt、pyproject.toml、pom.xml、Gradle、go.mod 和 CMake 清单推断 FastAPI、Django、Flask、Spring、Gin、Echo 和 CMake。结果为技术栈线索。
- 对上传 ZIP 中的普通文件建立路径、SHA256、大小、行数和语言索引。支持语言使用 Tree-sitter 解析，保存根节点类型、命名节点计数和语法错误计数。
- 按安全规范检查和漏洞候选挖掘两个开关独立选择服务器内置规则。当前 12 条规则覆盖弱摘要、硬编码凭据、TLS 校验、危险复制 API、Shell 命令、动态 SQL 和反序列化 API。
- 规则发现包含 engine、analysis_kind、rule_id、finding_type、severity、confidence、CWE、代码行号和指纹。发现以待审核状态入库，代码片段来自上传文件。
- 页面提供文件索引、覆盖警告、规则来源、流程筛选、代码证据和人工审核。

该阶段使用结构匹配规则生成待审核候选。静态匹配的置信度来自规则元数据，严重程度独立配置。完整符号索引、跨文件调用关系、Source/Sink 数据流和 AI 调查在后续阶段实施。CodeQL 留待后续集成评估。

## 输入与执行限制

ZIP 继续采用 32 MiB 上传、5000 成员、128 MiB 总解压大小限制。解压前拒绝越界路径、符号链接、特殊文件、重复路径、加密成员及不支持的压缩格式。只把支持的普通源文件写入私有临时目录，读取其内容并计算摘要；仓库中的构建脚本和配置作为数据处理。

单个源文件上限 2 MiB，AST 解析上限每文件 2 秒，节点计数上限 100000。依赖和版本控制目录排除，二进制、超限和语法错误文件会在索引中标注。达到节点计数上限时显示原因。Semgrep 缺少适用规则、跳过文件或报告错误时会生成覆盖警告。

Semgrep 使用打包的本地规则，关闭版本检查、指标上报和源文件中的 nosem 抑制指令。上传的 .semgrepignore 不参与配置。扫描器子进程使用参数数组，隔离环境变量，设置进程组、75 秒墙钟超时、CPU/文件描述符/16 MiB 输出限制和 256 MiB Semgrep 内存选项。Scanner Worker 容器内存为 1 GiB，任务软/硬超时为 180/210 秒。进程超时会终止整组子进程，并将任务标记为失败。

扫描失败会留下失败状态和审计事件。扫描成功时，文件索引和发现同事务提交。重复投递使用任务行锁和终态检查，避免重复结果。

## API

- POST /api/v1/scans 新增 scanner 表单字段，static 为默认值，mock 为演示模式。
- GET /api/v1/scans/{id}/files 支持分页、language 和 parse_status 筛选。
- GET /api/v1/rules 返回服务器规则目录。
- GET /api/v1/findings 新增 engine 和 analysis_kind 筛选。
- 扫描任务增加 scanner、technologies、warnings，发现增加规则来源、CWE 和结束行号。
