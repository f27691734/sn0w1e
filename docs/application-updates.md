# 替换应用包并重启容器

业务代码更新使用独立应用包。运行镜像提供 Python、已安装的依赖和 Nginx。后端代码、数据库迁移、前端构建产物和 Nginx 配置从宿主机 application 目录以只读方式挂载。

当前应用更新加入可选 Agent 完整对话追踪，沿用现有镜像，自动迁移至 Alembic 0007。开启方式和保留内容见 [对话追踪](agent-tracing.md)，包内附带 AGENT-TRACING.md。

## 首次切换现有离线部署

下载 Release 中的 ai-security-audit-application.tar.gz 和同名 .sha256 文件，放在同一目录。在现有离线部署目录下核对 SHA256，再将包解压到独立目录：

```bash
sha256sum -c ai-security-audit-application.tar.gz.sha256
mkdir update-release
tar -xzf ai-security-audit-application.tar.gz -C update-release
bash update-release/application-update/install.sh "$PWD"
```

每次更新使用新的解压目录，例如 update-release-2，便于识别版本和保留原包。安装器保留部署目录的 .env，使用已有镜像进行运行依赖检查。依赖匹配时，安装器停止应用容器，备份原应用目录，复制经过校验的新代码并重建应用容器。原来的 PostgreSQL、Redis 和数据卷继续使用，原 compose.expose.yaml 会被加载。

应用包需要配套的运行依赖。Phase 5 首次升级请使用 [运行升级包](phase5.md)，其中包含 PDF 生成依赖、字体、LangGraph、Semgrep、Tree-sitter 和匹配的应用包。安装器需要 Docker、包内 Compose、Bash 和 Linux 常用的 flock 等工具。前端默认通过 0.0.0.0:8089 提供访问，可在部署目录 .env 设置 AUDIT_BIND_ADDRESS 和 AUDIT_PORT。已有 compose.expose.yaml 的端口配置具有更高优先级。

Phase 6 复用 Phase 5 运行依赖，直接使用应用包升级。可选验证 Worker 默认不启用，登记与运行方式见 [Phase 6](phase6.md)；应用包中附带同一说明 PHASE6.md。

共享主机可使用同一 Release 附带的 ai-security-audit-project-storage.tar.gz 配置补丁，见 [项目独立数据目录](shared-host-storage.md)。后续应用更新会继续加载既有 compose.storage.yaml，不改变业务数据位置。

## 后续应用更新

重复下载、校验、解压、执行安装脚本这四个步骤。前端页面、后端业务逻辑和数据库迁移均放入应用包。安装器只从应用包清单中复制文件，旧版本已删除的代码文件会随整个应用目录替换而移除。

更新会重启 API、两个 Worker 和前端，请在维护时段等待当前扫描完成后执行。包含数据库迁移时，先备份数据库，再进行升级。旧应用保留在 .application-backups 中，数据库变更的回退需按相应迁移和数据库备份处理。

应用容器启动失败时，查看日志并使用备份目录检查旧版本。安装器会保留旧应用和现有业务数据，显示失败命令。

## 日常管理

切换到应用包模式后，使用应用包安装器进行更新。在离线部署目录使用以下命令管理服务。安装器会生成 manage.sh，自动加载 runtime、application、可选验证配置和 expose 配置。原 start.sh 用于首次导入镜像，日常使用：

```bash
./manage.sh ps
./manage.sh logs --tail=100 backend scanner-worker
./manage.sh up --no-build --pull never -d --wait
```

使用自定义 Compose 项目名时，安装脚本和 manage.sh 均通过 AUDIT_COMPOSE_PROJECT 指定该名称。

## 哪些改动需要更新镜像

| 改动 | 更新方式 |
| --- | --- |
| Python 业务代码、API、扫描逻辑 | 更新应用包，重启应用容器 |
| Vue 页面、样式和前端 npm 依赖 | 在联网构建端生成前端产物，更新应用包 |
| Python 运行依赖、Python 版本、操作系统组件 | 构建并导入新的运行镜像，再安装应用包 |
| PostgreSQL 或 Redis 版本 | 单独安排运行镜像升级和数据兼容性验证 |

安装器会比较包内 pyproject.toml 与运行镜像中记录的 Python 版本约束和运行依赖列表。新增或更改运行依赖时，安装器会在停止服务前提示更新镜像。

## 构建应用包

联网构建机准备项目源码和 Node.js 24 后，在仓库根目录执行：

```bash
bash scripts/package-application.sh /tmp/application-release
```

打包命令使用 npm ci 和 npm run build 生成前端产物，并打包后端源文件和迁移。构建机需要 Git、Node.js 24、npm、Bash 和 Linux 标准归档工具。内网服务器直接使用包内前端产物。

GitHub Actions 的 Build application update 工作流在前后端源码变更后自动构建并发布应用包，也可手动运行。
