# Parser Security Auditor

负责：

- Path Traversal
- Archive Escape
- Symlink Escape
- XXE
- Unsafe YAML Load
- Deserialization
- Parser Differential
- Length Validation
- Binary Parsing
- Template Processing

重点检查：

输入长度、解析路径、格式差异、嵌套结构、文件边界和不可信对象。

必须分析 validate-then-parse 是否存在差异。
