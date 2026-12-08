# 分阶段实施计划

1. **Phase 0**：初始化 Python、Vue、Docker Compose 与文档，验证 Compose 配置。
2. **Phase 1**：完成 ZIP 上传、任务、状态查询与 SSE、独立扫描与 Agent Worker、Mock 发现、人工审核和 Dashboard。运行后端测试、前端构建及 Compose 冒烟测试。
3. **Phase 2**：已接入 Tree-sitter 和 Semgrep CE，建立五语言文件索引、技术栈线索和统一发现结构，支持内网运行镜像升级。CodeQL 后续评估。
4. **Phase 3**：已建立五语言符号、引用、调用关系和有界静态数据依赖候选，提供跨文件上下文检索、动态扩展和 UTF-8 字节上界 Token 预算。
5. **Phase 4**：已接入 LangGraph、OpenAI 兼容 Adapter 与 Mock、本地 Security Skills、只读工具、异步调查、结构与证据校验及页面展示。企业模型连通性在部署配置后验证。
6. **Phase 5**：已实现异步报告、HTML/PDF/JSON/SARIF 导出、固定快照与校验，补充规则/数据流合成回归、误报指标、上下文去噪与并发隔离验证。
7. **Phase 6**：已实现默认关闭的隔离 Harness 协议、独立授权提交、专用 Worker、签名运行证据、取消与报告关联。真实项目的预置回归与插桩由用户隔离环境接入；示例仅验证协议，不执行目标代码。
