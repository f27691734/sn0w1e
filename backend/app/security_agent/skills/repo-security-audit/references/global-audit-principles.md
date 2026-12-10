# Global Audit Principles

## 1. Full Code Coverage

所有纳入审计范围的代码文件必须进入资产清单。

所有支持的代码文件必须完成基础安全审计。

不允许因为低风险而跳过文件。

风险只决定深度和优先级。

## 2. Risk-Driven Deep Analysis

高风险区域优先进行：

- 函数体分析
- 上下文扩展
- 跨文件追踪
- 调用链分析
- Source/Sink 分析
- 权限分析
- 业务逻辑分析

低风险区域也必须完成基础检查。

发现风险后自动升级调查深度。

## 3. Multiple Investigation Paths

漏洞调查支持：

- Attack Surface Driven
- Sink Driven
- Business Logic Driven
- Rule Driven
- Historical Risk Driven

不得依赖静态扫描候选才能启动调查。

## 4. Attack Surface Definition

攻击面包括：

- 外部网络用户
- 普通认证用户
- 低权限用户
- 管理员
- 本地非特权用户
- 进程间调用者
- 内部服务
- IPC 调用者
- 内核 API 消费者
- 消息系统生产者和消费者
- 管理接口

不得将攻击者限定为互联网匿名用户。

## 5. Security Impact

安全影响包括：

- Confidentiality
- Integrity
- Availability
- Privilege Escalation
- Cross-Tenant Access
- Resource Exhaustion
- Memory Safety
- Resource Leak
- Reference Imbalance
- Authentication Bypass
- Authorization Bypass

DoS、资源泄漏和生命周期问题属于安全审计范围。

## 6. Weakness Classification

即使无法证明实际利用，也允许报告安全编码弱点。

必须区分：

- Confirmed Vulnerability
- High Confidence Vulnerability
- Potential Vulnerability
- Security Weakness
- Unknown

不得将所有不安全编码直接描述为已确认漏洞。

## 7. Parameter Validation

所有漏洞调查都必须尽可能识别：

- 输入类型校验
- 长度校验
- 范围校验
- 格式校验
- 权限校验
- 租户校验
- Sanitizer
- 参数化查询
- 安全转换

参数校验必须结合实际危险操作判断有效性。

## 8. Git History

有 Git 时分析全部可用历史。

Git 作为辅助风险线索，不单独建设 Agent。

Commit Message 反映开发意图。

Diff 反映实际代码变化。

历史信息不能直接作为漏洞结论。

## 9. CVSS

统一采用 CVSS 3.1。

评分由 Python 确定性计算。

当前 Phase 3 只形成评分所需指标和依据，最终评分及报告收口留待未来阶段。

## 10. No Dynamic Validation

禁止执行：

- PoC
- Exploit
- 动态漏洞验证
- 不可信代码运行
- 任意 Shell 命令
- 未经授权的公网访问
