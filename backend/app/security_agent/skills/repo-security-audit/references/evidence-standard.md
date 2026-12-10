# Evidence Standard

## 1. Evidence Types

支持：

- Code Evidence
- Call Evidence
- Dataflow Evidence
- Configuration Evidence
- Interface Evidence
- Security Control Evidence
- Git Evidence

## 2. Required Fields

每条 Evidence 至少包含：

- evidence_id
- evidence_type
- project_id
- snapshot_id
- file_path
- start_line
- end_line
- content_hash
- source_tool
- source_version
- collection_time
- verification_status

## 3. Evidence Integrity

Evidence 必须属于当前代码快照。

文件路径必须在仓库范围内。

行号必须存在。

代码摘要必须与实际文件内容对应。

工具失败、截断和未解析结果必须明确记录。

## 4. Claim Relationship

论断与证据关系：

- supports
- refutes
- contextualizes

每个重要安全论断必须有对应证据。

## 5. Unknown Handling

证据不足时：

- 不得编造路径。
- 不得编造函数。
- 不得编造行号。
- 不得把假设作为事实。
- 必须记录未知条件。

## 6. Evidence Sharing

不同调查任务通过 Evidence ID 共享证据。

禁止依赖复制未经校验的自然语言结论。

## 7. Immutable Evidence

已经验证的 Evidence 不允许静默修改。

如果代码快照变化，必须生成新的 Evidence。
