# 实施顺序

1. 架构检查：完成。
2. Agent Core：完成。
3. Artifact Engine：完成。
4. Phase 1 信息收集：工程实现完成，真实内部模型语义尚待验收。
5. 旧实现清理：删除 V1/V2 和旧验证运行代码，连接当前入口，保留基础业务与历史数据结构。
6. Phase 2 威胁面分析：尚未开始，等待下一批批准。
7. Phase 3 漏洞识别：尚未开始。
8. 四文件 Controller→Service A–E、五语言与真实内部模型验收：Phase 3 后执行。

本次不提前实现后续阶段，不进行生产部署。历史阶段验收报告记录当时状态，当前范围以本文件、architecture.md 和 security-agent/retired-cleanup.md 为准。
