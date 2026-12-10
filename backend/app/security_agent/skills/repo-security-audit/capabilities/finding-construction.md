# Finding Construction

## Objective

将调查结果转换为结构化 Finding 候选。

## Required Information

- finding_id
- title
- vulnerability_type
- CWE
- classification
- severity
- confidence
- project_id
- snapshot_id
- file_path
- start_line
- end_line
- code_excerpt
- attacker_profile
- attack_surface
- source
- sink
- attack_path
- parameter_validation
- security_controls
- trigger_conditions
- security_impact
- remediation
- evidence_ids
- assumptions
- unknowns

## Classification

- confirmed_vulnerability
- high_confidence_vulnerability
- potential_vulnerability
- security_weakness
- unknown

## Rules

不允许伪造文件路径和行号。

不允许把模型推断伪装成工具证据。

不允许将危险 API 直接判定为漏洞。

不允许为了生成完整 Finding 而编造触发条件。
