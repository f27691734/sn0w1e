# Phase 6 完整离线部署

此包一次安装 Phase 0–6 当前功能及全部运行依赖，不需要先装 Phase 4、5 或应用更新包。适用于 Linux x86_64、已有 Docker Engine 的内网服务器。包含独立 Compose 2.24.7、四个镜像、挂载应用代码、前端构建产物、字体、数据库迁移和管理脚本。目标服务器不需要安装 Python、Node.js、pip、npm 或访问外网。

统一工作根目录为 `/data_disk/w00918904/sn0w1e`，不要再创建 ai-security-audit-offline 子目录。默认监听 `0.0.0.0:8089`。AI 默认 Mock，隔离动态验证默认关闭。

## 先整理旧部署

已确认无需保留旧业务数据时，以下操作只针对已知旧项目 sn0w1e，停止并移除容器及其命名数据卷，保留镜像和其他项目。此处数据卷删除不可恢复；需要保留业务数据时跳过 volume rm，并按后面的旧数据说明处理。

```bash
docker ps -aq --filter label=com.docker.compose.project=sn0w1e | xargs -r docker rm -f
docker volume ls -q --filter label=com.docker.compose.project=sn0w1e | xargs -r docker volume rm
cd /data_disk/w00918904
mv sn0w1e "sn0w1e-backup-$(date +%Y%m%d-%H%M%S)"
mkdir sn0w1e
```

如果目录已经清空，无需执行 mv，但仍需停止旧容器。旧目录暂存便于找回模型配置，验收完成后可自行清理。不要执行针对全机的 docker system prune --volumes。

## 下载、解压和启动

在能联网的电脑下载该 Release 的两个附件：ai-security-audit-offline-linux-amd64.tar.gz 及同名 .sha256。将它们放到服务器 `/data_disk/w00918904`，与新工作目录同级。

```bash
cd /data_disk/w00918904
sha256sum -c ai-security-audit-offline-linux-amd64.tar.gz.sha256
tar -xzf ai-security-audit-offline-linux-amd64.tar.gz --strip-components=1 -C sn0w1e
cd sn0w1e
bash start.sh
./manage.sh ps
```

每条命令成功后再执行下一条。启动脚本先验证文件和架构，生成本机随机密码与独立数据卷命名空间，导入全部镜像，然后以 --no-build --pull never 启动六个核心服务。无需在服务器构建镜像或安装 Compose 插件。校验通过不等于启动完成，最终应看到 Installed/运行信息与六个核心服务；通过健康接口检查是否成功。

```bash
curl -fsS http://127.0.0.1:8089/api/v1/health
```

预期为 `{"data":{"status":"ok"}}`。浏览器访问 `http://服务器IP:8089`。此版本无用户登录功能，按内部应用管理网络访问权限。

## 全新数据与旧数据

默认全新安装生成 `.env` 中的 AUDIT_DATA_NAMESPACE，使用独立 PostgreSQL、Redis、上传和报告卷。旧卷保留，但不会自动加载；这避免新密码误连旧数据库。命名空间是数据定位信息，日后不要随意修改或删除 .env。

如需保留旧数据，不要按默认全新方式启动后再随意切换。应先备份旧 PostgreSQL 和命名卷，将**实际运行的旧部署**中的 .env 复制到新根目录，再启动。旧 .env 未设置 AUDIT_DATA_NAMESPACE 时默认使用原 sn0w1e_* 数据卷；原数据库密码必须保留。自定义过项目或数据卷名的部署需按实际命名设置命名空间。启动会迁移至 Alembic 0006，应提前保存数据库备份。不存在可用旧 .env 时，先恢复连接配置，不能以新随机密码直接复用旧数据库。

## 根目录结构与日常命令

```text
/data_disk/w00918904/sn0w1e/
├── start.sh                 # 首次校验、导入镜像和启动
├── manage.sh                # 日常管理；包中直接提供
├── docker-compose           # 离线 Compose，无需系统插件
├── compose.yaml             # 镜像及数据卷
├── compose.application.yaml # 应用挂载与端口
├── compose.verification-runtime.yaml
├── .env                     # 本机密码、数据定位、端口和模型配置
├── application/backend/     # 后端业务代码和迁移
├── application/frontend/    # 已构建的前端
├── verification/            # 可选验证登记及模板
├── images.tar.gz
├── PHASE4.md
├── PHASE5.md
└── PHASE6.md
```

```bash
cd /data_disk/w00918904/sn0w1e
./manage.sh ps
./manage.sh logs --tail=100 backend scanner-worker agent-worker frontend
./manage.sh stop
./manage.sh up --no-build --pull never -d --wait
```

修改业务代码配置后需要重新创建对应容器；restart 不会加载 .env 变化。首次安装后日常使用 manage.sh，start.sh 用于原始完整包校验和镜像导入；后续应用更新后不要用旧完整包清单校验新应用文件。

## 模型接入

修改根目录 `.env`，保留 POSTGRES_PASSWORD、AUDIT_DATA_NAMESPACE 和端口，只添加或修改以下配置。默认 mock 无需模型接口即可验证业务流程。

```dotenv
AUDIT_LLM_PROVIDER=openai
AUDIT_LLM_BASE_URL=http://你的内网模型地址:端口/v1
AUDIT_LLM_MODEL=你的模型名称
AUDIT_LLM_API_KEY=你的APIKey
```

```bash
./manage.sh up --no-build --pull never --no-deps --force-recreate -d --wait backend agent-worker
```

OpenAI 兼容协议、企业 CA 及其它参数见 PHASE4.md。该文件中的历史升级路径用于旧部署，模型参数说明仍适用。四格式报告见 PHASE5.md。隔离验证需要自行登记授权 Harness 和独立凭证，见 PHASE6.md；不影响普通扫描和 AI 审计。

## 后续更新

业务代码更新下载新的小应用包，解压到根目录的 updates/版本号，再执行其中的 install.sh，目标参数始终为 `/data_disk/w00918904/sn0w1e`。仅运行依赖变更时才导入新的运行镜像。不要把最新应用更新包安装到旧备份目录。

## 构建与交付验证

联网打包机使用当前 Docker Compose（支持 --no-env-resolution、--no-path-resolution）、Python 3、Node.js 24、Docker 与 curl。先构建 backend/frontend 并拉取 postgres/redis，再运行 scripts/package-offline.sh。完整归档中不包含本机 .env、模型密钥或启用状态的验证登记。发布工作流会校验整个清单；目标平台 Ubuntu 18.04 / Docker 20.10.2 的最终运行结果以用户服务器验收为准。
