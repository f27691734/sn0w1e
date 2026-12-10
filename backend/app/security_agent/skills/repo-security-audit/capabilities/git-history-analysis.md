# Git History Analysis

## Objective

使用 Git 历史提供辅助风险线索。

## Procedure

1. 检查 Git 是否存在。
2. 记录可用 Commit 范围。
3. 分批获取全部可用历史。
4. 提取 Commit Message。
5. 提取变更文件。
6. 识别安全敏感变更。
7. 识别历史安全修复。
8. 建立 Historical Risk Signals。

## Important

Commit Message 作为高可信开发意图。

Diff 作为实际变更证据。

不得仅凭 Commit Message 判断安全修复已经生效。

## Output

- commit_summary
- requirement_signals
- security_change_signals
- changed_files
- historical_security_fixes
- history_completeness
