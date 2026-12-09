# 共享主机：仅调整本项目的数据存储

此补丁适用于尚未投入业务、可从空数据开始的完整离线部署。现有镜像和应用代码继续使用；只生成 compose.storage.yaml、准备 data 目录并让 manage.sh 加载它。不修改 Docker daemon.json，不迁移 DockerRootDir，不重启 Docker 服务。

当前工作目录为 /data_disk/w00918904/sn0w1e。确认不需要旧业务数据后，仅清理 sn0w1e 项目：

```bash
docker ps -aq --filter label=com.docker.compose.project=sn0w1e | xargs -r docker rm -f
docker volume ls -q --filter label=com.docker.compose.project=sn0w1e | xargs -r docker volume rm
docker network ls -q --filter label=com.docker.compose.project=sn0w1e | xargs -r docker network rm
```

保留当前部署目录、.env、应用文件、镜像和部署包，不需要重新解压完整离线包或执行 start.sh。

下载同一 Release 的 ai-security-audit-project-storage.tar.gz 和同名 .sha256，放入部署根目录。以 root 执行，每步成功再继续：

```bash
cd /data_disk/w00918904/sn0w1e
sha256sum -c ai-security-audit-project-storage.tar.gz.sha256
mkdir -p storage-fix
tar --same-permissions -xzf ai-security-audit-project-storage.tar.gz -C storage-fix
bash storage-fix/storage-update/setup.sh "$PWD"
./manage.sh config --quiet
./manage.sh up --no-build --pull never -d --wait --wait-timeout 180
./manage.sh ps
curl -fsS http://127.0.0.1:8089/api/v1/health
```

setup.sh 不停止或创建容器，不删除卷。它拒绝覆盖已有 data 目录或存储配置，也拒绝修改不匹配的管理脚本；有现存业务数据时应先制定备份和迁移方案。原管理脚本备份为 manage.sh.before-project-storage。未来应用安装器也会保留并加载存储覆盖文件。

数据库位于 data/postgres，Redis 位于 data/redis，上传位于 data/uploads，报告位于 data/reports，扫描等临时文件位于 data/tmp，Nginx 缓冲位于 data/nginx-cache。应用目录使用镜像中 audit 用户的 UID/GID 10001；数据库目录由官方镜像入口调整权限。PostgreSQL Unix socket、其它小临时目录使用受限 tmpfs。

上传只对 API 可写、对 Worker 只读；报告只对 Scanner Worker 可写、对 API 只读。既有应用挂载、只读根文件系统、能力限制、队列和默认关闭的验证 profile 均保留。

本项目容器的 Docker 日志限制为每个最多 3 个 1 MiB 文件。共享 Docker 的镜像、容器元数据和这些受限日志仍在管理员配置的目录中；本补丁不能把同一 Docker daemon 下单个项目的镜像存储单独迁走，也不清理其他用户的系统盘内容。若连创建容器元数据都失败，需要主机管理员处理共享系统盘空间。
