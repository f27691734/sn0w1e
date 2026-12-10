# CVSS 3.1 Assessment Standard

采用 FIRST CVSS 3.1。

## Base Metrics

AV:
- Network
- Adjacent
- Local
- Physical

AC:
- Low
- High

PR:
- None
- Low
- High

UI:
- None
- Required

S:
- Unchanged
- Changed

C:
- None
- Low
- High

I:
- None
- Low
- High

A:
- None
- Low
- High

## Rules

LLM 负责提供指标判断和依据。

Python 负责：

1. 校验指标。
2. 生成 Vector String。
3. 使用标准算法计算分数。
4. 确定严重程度。
5. 检查评分一致性。

缺少必要指标时不强制评分。

纯安全规范不符合项不强制使用 CVSS。

参考：

https://www.first.org/cvss/v3.1/specification-document
