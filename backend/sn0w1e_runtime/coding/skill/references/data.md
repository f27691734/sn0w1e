# 数据处理 · 1.1.0

适用于业务 JSON、XML、对象持久化及 IPC。输入边界应先固定字节表示、模式与资源预算，再构建业务对象。框架默认值需要结合版本说明。

| 主题 | 编码规范 | 材料与例外 |
| --- | --- | --- |
| 反序列化 · CWE-502 | 使用显式数据模式，限定允许类型和集合长度，业务对象由校验后的字段构造。 | 记录消息版本与生产者信任约定。保留对象类型信息与允许任意类型是不同属性。 |
| XML · CWE-611 | 使用统一解析配置，关闭非必要的外部资源加载和 DTD 支持，限制深度和总量。 | 核对解析库支持的配置及初始化失败处理。依赖项名称不能证明选项生效。 |
| 输入校验 · CWE-20 | 字段类型、取值、单位、跨字段关系和失败响应应一致，协议采用明确字符集。 | 区分传输格式检查与业务约束。数据绑定成功只证明部分格式要求。 |

## 安全实现

```go
func validWindow(offset, length, total uint64) bool {
    return offset <= total && length <= total-offset
}
```

Java 需要指定 StandardCharsets.UTF_8 等协议字符集，C/C++ 明确有符号转换前提，Python 对字节和文本分别限定规模。DATA-01 检查 Java 无参字节转换。验收包括空记录、合法上下界和不同版本的正常互通。

参考 OWASP Input Validation Cheat Sheet 与 XML External Entity Prevention Cheat Sheet。
