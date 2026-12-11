# 完整离线包的构建与部署

当前源码实现新 Security Agent 的 Phase 1→2→3，输出供人工复核的安全候选，不包含旧 V1/V2、最终报告收口或动态验证。[内网服务器全新部署、旧环境整理和模型配置教程](clean-deployment.md)。

## 联网 Linux 打包机

服务器只需 Docker Engine、Bash、tar、gzip、sha256sum、od、xargs 等标准工具。完整包提供 Compose 2.24.7，内网不需要安装 Python、Node.js、pip、npm 或连接外源。

打包机需要 Git、Python 3、Node.js 24、curl、Docker 和当前 Compose，支持 --no-env-resolution 与 --no-path-resolution。按 README 准备本机 .env，再运行：

```bash
docker compose -p sn0w1e build backend frontend
docker compose -p sn0w1e pull postgres redis
bash scripts/package-offline.sh /tmp/ai-security-audit-offline
tar -C /tmp -czf ai-security-audit-offline-linux-amd64.tar.gz ai-security-audit-offline
sha256sum ai-security-audit-offline-linux-amd64.tar.gz > ai-security-audit-offline-linux-amd64.tar.gz.sha256
```

输出目录必须不存在。SOURCE_PROJECT 可选择构建时项目名。脚本检查镜像 CPU 架构，下载并校验官方 Compose，去除构建定义及打包机路径，保持环境变量占位符，不读取服务 env_file。包中直接提供应用挂载、manage.sh、当前 Security Agent、部署与模型文档。

## 自动发布与验收

GitHub Actions 的 Build offline deployment release 工作流在修改打包脚本或对应工作流后构建 Linux amd64 完整包。对应 Release 使用 offline-amd64-提交号 标签，附件为 ai-security-audit-offline-linux-amd64.tar.gz 和同名 .sha256。

先校验外部 SHA256，再解压并执行 start.sh；start.sh 校验包内清单和架构，仅使用 docker load 与 --no-build --pull never 启动。下载及内网目标机的最终验收步骤见全新部署教程。

后续依赖不变的代码更新使用 [小应用包](application-updates.md)，目标目录始终是当前工作根目录，不需要重新下载完整包。
