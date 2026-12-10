# Coverage Standard

所有纳入范围的代码文件必须进入 File Inventory。

每个文件至少完成基础安全审计。

基础审计和深度审计必须分开记录。

文件状态：

- pending
- inventoried
- basic_audited
- deep_audited
- finding_identified
- blocked
- failed
- unsupported
- excluded

一个文件可以包含多个 Finding。

一个 Finding 可以关联多个文件。

读取文件不代表完成审计。

AST 解析成功不代表完成审计。

Semgrep 无命中不代表完成 AI 安全审计。

文件未完成时必须记录原因。

预算不足时必须保留未完成状态。
