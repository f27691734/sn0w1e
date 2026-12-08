# 内网离线部署

内网服务器运行已有的 Docker Engine。打包机需要能访问 GitHub、Docker Hub、PyPI 和 npm。镜像内已包含运行依赖，离线包提供独立 Compose v2.24.7 二进制。服务器需要 Bash、tar、gzip、sha256sum、od 等标准 Linux 工具。

## 在联网 Linux 机器制作离线包

打包机和服务器必须具有相同 CPU 架构。运行 `uname -m` 检查，x86_64 对应 amd64，aarch64 对应 arm64。打包机另需 Git、Python 3、curl、Docker Compose 和可用的 BuildKit 构建器。

在最新代码的仓库根目录，先按照主 README 生成 `.env`，然后执行：

```bash
docker compose -p sn0w1e build backend frontend
docker compose -p sn0w1e pull postgres redis
bash scripts/package-offline.sh /tmp/ai-security-audit-offline
tar -C /tmp -czf ai-security-audit-offline.tar.gz ai-security-audit-offline
sha256sum ai-security-audit-offline.tar.gz > ai-security-audit-offline.tar.gz.sha256
```

企业 TLS 代理下，构建阶段使用主 README 的 CA 配置。打包脚本从现有镜像导出运行环境，并从 Docker 官方发布下载 Compose，核验其 SHA256。每次更新代码后重新构建、打包。打包输出目录必须尚不存在。通过 `SOURCE_PROJECT` 可选择构建时使用的 Compose 项目名称。

通过已获准的文件传输渠道，将归档文件和外部 SHA256 文件传到内网服务器。包中包含四个镜像、Compose 二进制、纯运行 Compose 配置、架构信息、内部校验清单和启动脚本。解压包大小会高于压缩包，请预留镜像导入和 Docker 运行所需的空间。

## 在内网 Linux 服务器安装和启动

将归档及校验文件放在同一目录：

```bash
sha256sum -c ai-security-audit-offline.tar.gz.sha256
tar -xzf ai-security-audit-offline.tar.gz
cd ai-security-audit-offline
bash start.sh
```

首次启动在包目录生成 `.env` 和随机 PostgreSQL 密码。已有配置会继续使用。启动脚本先校验文件和架构，再导入镜像，通过包内 Compose 启动服务。Compose 配置只有运行定义，镜像拉取策略为 `never`，启动命令同时指定 `--no-build --pull never`。整个启动过程只访问本机 Docker 和服务内部网络。

默认 Compose 项目名为 `sn0w1e`，对应此前按仓库默认名称启动时的数据卷。首次迁移已有部署时，应核对 `docker compose ls` 和旧项目名称，并把原部署的 `.env` 安全地复制到离线包目录。若原来使用自定义项目名，通过 `AUDIT_COMPOSE_PROJECT=原项目名 bash start.sh` 保持相同项目名。升级前备份数据库和上传卷。

在 Docker 宿主机访问 `http://127.0.0.1:8089`。在本地电脑浏览器访问远端服务器时，可使用已有 SSH 连接转发端口：

```bash
ssh -L 18089:127.0.0.1:8089 用户名@内网服务器地址
```

随后在本地电脑打开 `http://127.0.0.1:18089`。端口和项目名修改后，相应调整后续命令。Phase 1 当前使用演示扫描，尚未实现登录。

## 日常运行

下列命令均在解压后的包目录运行。自定义过项目名时，将 `sn0w1e` 替换为该名称。

```bash
./docker-compose -p sn0w1e ps
./docker-compose -p sn0w1e logs --tail=100 backend scanner-worker frontend
./docker-compose -p sn0w1e down
./docker-compose -p sn0w1e up --no-build --pull never -d --wait
```

修改包目录的 `.env` 中的 `AUDIT_PORT` 可更换监听端口。已有数据库密码与初始化卷时的密码必须一致。停止服务后命名卷仍保存业务数据。

如果架构检查失败，需要在与服务器同架构的打包机重新制作离线包。校验失败时重新传输原包并核对可信渠道提供的外部 SHA256。若 Docker 启动失败，查看上面的服务日志。本项目已在云端 Linux 环境验证，Docker 20.10.2 与 Ubuntu 18.04 的实际运行情况仍需在目标服务器验证。

## 从 GitHub Release 获取离线包

仓库的 Actions 工作流 `Build offline deployment release` 可以在 GitHub 的 Linux amd64 Runner 上构建镜像、生成并校验离线包，再将压缩包和外部 SHA256 文件发布到 Releases。修改打包脚本或工作流并推送到 main 时自动运行，也可以在 Actions 页面手动运行。

在能访问 GitHub 的电脑上，从对应 Release 的 Assets 下载 `ai-security-audit-offline-linux-amd64.tar.gz` 和同名 `.sha256` 文件，再传入内网并按照本文的安装步骤操作。该工作流使用运行期间的 GitHub Token 上传附件。

## 日常更新使用应用包

初次离线安装完成后，可以切换到独立应用包模式。普通代码更新只需下载新的应用包，替换挂载的后端代码和前端构建产物，再重启应用容器。运行依赖或系统组件变更时更新镜像。

[首次切换与应用包更新教程](https://github.com/f27691734/sn0w1e/blob/main/docs/application-updates.md)
