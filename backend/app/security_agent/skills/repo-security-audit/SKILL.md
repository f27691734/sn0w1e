---
name: repo-security-audit
description: Stage-driven repository security audit for
  Python, Java, C, C++, Go and other supported codebases.
---

# Repo Security Audit

对已授权代码仓执行安全审计。

适用于：

- 完整产品代码仓库
- 产品模块
- 服务端项目
- CLI
- 协议栈
- 解析器
- 插件
- SDK
- 类库
- IPC 和本地服务
- 内核 API 消费者

已注册入口和导出的 public/exported API 均可以作为后续分析起点。

## 1. Active Pipeline

当前版本只实现三个阶段：

1. 信息收集 information-collection
   → stages/phase-1-information-collection.md

2. 威胁面分析 threat-surface
   → stages/phase-2-threat-surface.md

3. 漏洞识别 vulnerability-identification
   → stages/phase-3-vulnerability-identification.md

## 2. Future Pipeline

以下阶段只预留未来扩展：

- Phase 4：未来独立验证阶段。
- Phase 5：未来挑战式复核与误报反思。
- Phase 6：未来制品复核与最终报告。

当前不得加载、执行或创建这些阶段的产物。

当前版本不执行 PoC 和动态验证。

## 3. Loading Rules

每次只加载当前阶段的执行文件。

按阶段执行文件中的引用按需加载：

- capabilities/
- roles/
- references/
- templates/

不要一次加载所有能力文件。

不得读取其他阶段的执行文件。

上游产物必须经过 Artifact Contract 校验后才能被后续阶段消费。

## 4. Global Principles

### Context Isolation

不同阶段使用独立上下文。

共享信息通过已校验的产物引用传递。

### Artifact Driven

每个阶段必须调用 LLM 并生成 Markdown 产物。

Python 根据 Artifact Contract 判断是否完成。

### Evidence Grounded

所有代码相关结论必须有真实代码证据。

### Full Coverage

所有纳入范围的代码文件必须完成基础安全审计，或者明确记录无法完成的原因。

风险等级只影响深度和优先级，不允许跳过文件。

### Deterministic Closure

工具执行、路径校验、证据验证、状态管理和结果发布由 Python 负责。

### Human Review

AI 只产生待审核结果。

人工审核状态不得由 AI 修改。

## 5. Audit Flow

Phase 1 → Phase 2 → Phase 3。

每个阶段完成后必须经过 Python Artifact Validator。

当前阶段不通过时，进入同一 operation 的修复循环。

阶段通过后，Orchestrator 才能进入下一阶段。

## 6. Evidence Principles

- 代码位置必须由程序验证。
- 调用关系必须来自真实解析或分析工具。
- Source / Sink 必须保留来源。
- 安全控制必须有实际代码证据。
- 未知条件必须明确标记。
- 不得把危险 API 调用直接等同于漏洞成立。
- 不得把未分析代码标记为安全。

## 7. Current Output Scope

当前三个阶段输出：

- Project Profile
- Component Map
- Interface Inventory
- File Inventory
- Threat Model
- Attack Surface Map
- Threat Scenarios
- Coverage Baseline
- Investigation Results
- Finding Candidates

当前不输出最终漏洞审计报告。

最终报告属于未来 Phase 6。
