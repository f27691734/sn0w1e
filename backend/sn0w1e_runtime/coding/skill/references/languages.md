# 语言与企业适配 · 1.1.0

| 语言 | 编码约定 | 边界 |
| --- | --- | --- |
| C | 容量和长度均注明单位，使用前验证范围，集中释放。例：if (offset > size || len > size - offset) return INVALID_RANGE; | 对应变量应为相同无符号类型。头文件按 C 解析，宏展开需人工核实。 |
| C++ | 容器持有资源，使用 std::span 表达有界借用，析构管理回收。 | 视图本身不会延长生命周期。 |
| Java | 明确 Charset，优先 try-with-resources，集中身份策略和异常处理。 | 类名和局部变量名不能证明运行时接收者类型。 |
| Python | with 管理资源，固定日志模板，明确 bytes 与 str 的转换。 | 动态绑定和别名需核实，导入源码时不执行模块。 |
| Go | 检查错误后再 defer 关闭，使用 context 传播任务期限，明确 goroutine 的完成条件。 | 可变切片可能共享存储，复制描述符并不复制内容。 |

## 维护规则

为每项例外记录企业条款编号、负责人、适用模块、理由、补偿措施、到期日与复验结果。公开版本只存放通用建议，内部标准单独维护。变更时提高知识版本，并用前后对照样例验证。企业规范可能比默认配置更严格。

## 版本

1.1.0 首次加入源码语法检查、十个领域的人工核对指南和离线 Java 样例。原有材料复核仍独立运行。

参考 [CWE](https://cwe.mitre.org/)、[OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)、[OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)、[SEI CERT](https://wiki.sei.cmu.edu/confluence/display/seccode)。
