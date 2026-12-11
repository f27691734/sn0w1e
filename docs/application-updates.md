# 应用和运行镜像更新

当前版本只有一个 AI 引擎 Security Agent，完成到 Phase 3。源码清理移除了旧 V1/V2、动态验证和旧部署覆盖文件。

应用包用于**当前运行布局**的后续更新：替换整个 application 目录，备份旧目录，再重建 backend、agent-worker、scanner-worker、frontend。不会仅复制新文件导致旧模块残留；不会操作 PostgreSQL/Redis 数据或其他 Compose 项目。

```bash
bash application-update/install.sh /data_disk/w00918904/sn0w1e
```

安装器校验 SHA256、运行依赖、Git 可用性和当前 Worker 布局。发现旧 agent-v2/verification 覆盖文件或旧基础服务时，在停止任何容器前拒绝安装；旧 V1/V2 需要新完整包，不强行兼容。旧源码备份仅留在部署备份目录，不作为运行入口。

依赖变化时先导入匹配的新运行镜像。联网打包使用 scripts/package-application.sh、scripts/package-runtime.sh 或 scripts/package-offline.sh；最终离线包需要 Python、Git、PyYAML、LangGraph、Tree-sitter、Semgrep、PDF 字体等全部运行依赖。

本轮没有发布部署包或操作用户环境。真实内部模型语义尚待内网验收。Phase 3 说明与 A–E 内网测试步骤见 SECURITY-AGENT/phase-3.md；数据库增量升级到 0017，只增加 WorkItem.audit_state，不增加占位表或运行依赖。旧 Phase 2 运行镜像若已包含现有依赖可使用应用包更新；未完成本批验收前不要覆盖用户部署。
