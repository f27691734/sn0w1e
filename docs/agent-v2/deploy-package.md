# V2 R7 累计离线应用包：当前服务器安装

目标工作根：`/data_disk/w00918904/sn0w1e`。当前镜像 offline-ec29c1423698、数据库 0007、Python 3.12.16。无需清空目录、重新导入运行镜像或安装宿主机 Python/npm。应用内容标识见 application/release.json；源码含本轮工作区改动，revision.txt 明确带 source 内容摘要，不冒充旧 Git 提交。

将应用包和 sha256 文件传到 `/data_disk/w00918904`，校验后解压到单独升级目录。包根目录是 application-update，不要解压覆盖当前工作根。

```bash
cd /data_disk/w00918904
# 文件名以实际收到的 V2 R7 包为准。
sha256sum -c ai-security-audit-v2-r7-97723d690944.tar.gz.sha256
mkdir -p sn0w1e-v2-r7-upgrade
tar -xzf ai-security-audit-v2-r7-97723d690944.tar.gz -C sn0w1e-v2-r7-upgrade
bash sn0w1e-v2-r7-upgrade/application-update/deploy-v2.sh /data_disk/w00918904/sn0w1e --check
bash sn0w1e-v2-r7-upgrade/application-update/deploy-v2.sh /data_disk/w00918904/sn0w1e
```

安装入口会：

1. 核验整个包的 SHA256 清单，使用当前运行镜像比较依赖定义和实际版本，禁止隐式联网补装。
2. 读取现有报告挂载，让 Agent 复用同一目录；在实际 Agent UID 下创建并删除临时文件核对写权限。检查过程不输出密码、API Key 或完整 Compose 环境。
3. 将数据库备份到工作根 backups/v2-r7-*，用 pg_restore --list 验证备份；备份 .env、管理脚本与相关 overlays。
4. 只修改 AUDIT_AGENT_ENGINE=v2、AUDIT_AGENT_V2_ENABLED=true；其余配置保留。新增 compose.agent-v2.yaml，仅给 Agent 对现有报告存储的写挂载。
5. 检查匹配运行环境，保留应用目录备份，重建当前项目的 API、Scanner、Agent、Frontend 容器；PostgreSQL/Redis和其他人的容器保持运行。
6. 后端执行增量 0008–0012；Agent 使用两个执行进程及 Beat。最后核对 0012 (head)、engine_version=v2 和 R7 capabilities。

如果检查或安装失败，请保留输出并停止；不要执行 down -v、全局 prune、Docker 根目录迁移或 Alembic downgrade。

安装后检查：

```bash
cd /data_disk/w00918904/sn0w1e
./manage.sh ps
./manage.sh exec -T backend alembic current
curl -fsS http://127.0.0.1:8089/api/v1/agent/config
curl -fsS http://127.0.0.1:8089/api/v1/agent-v2/capabilities
./manage.sh logs --no-color --tail=60 agent-worker
```

浏览器强制刷新现有 `http://服务器IP:8089`。新建或打开完成的静态扫描后启动 AI 审计，应显示 V2；即使静态发现为零也可启动。调优时开启对话记录。配置检查成功不等于已调用内网模型，实际模型响应需通过新审计及 Worker/对话日志确认。

仅切回 V1 新任务入口：

```bash
bash /data_disk/w00918904/sn0w1e-v2-r7-upgrade/application-update/rollback-v1.sh /data_disk/w00918904/sn0w1e
```

V2 表、历史和报告保留。正在运行的 V2 审计不会被这一配置动作自动取消，可在 V2 面板暂停或取消。原模型地址和凭据保持原值。

本包不含镜像、数据库、上传代码、.env 或私有模型密钥。本轮软件回归 319 项通过；部署辅助专项 14 项通过。安装是否成功以目标服务器输出为准，Cloud 预演不等同于已操作该服务器。
