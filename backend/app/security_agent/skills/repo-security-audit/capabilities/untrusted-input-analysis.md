# Untrusted Input Analysis

## Objective

识别可能受到攻击者控制的数据来源。

## Input Categories

- Network Input
- User Input
- File Input
- IPC Input
- Message Input
- CLI Input
- Environment Input
- Database Input
- Third-party Input
- Plugin Input

## Procedure

1. 根据接口和组件地图识别输入。
2. 识别输入所属信任等级。
3. 识别输入格式。
4. 识别可能影响的敏感资源。
5. 标记未知来源。

## Output

每个输入记录：

- input_id
- input_type
- source_component
- interface_id
- attacker_control
- trust_level
- evidence_ids
- assumptions

当前阶段不分析函数内部数据传播。
