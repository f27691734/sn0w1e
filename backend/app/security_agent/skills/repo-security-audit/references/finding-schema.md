# Finding Schema

## 1. Basic

- finding_id
- project_id
- scan_id
- snapshot_id
- title
- description

## 2. Classification

- vulnerability_type
- CWE
- finding_classification
- severity
- confidence

## 3. CVSS 3.1

- attack_vector
- attack_complexity
- privileges_required
- user_interaction
- scope
- confidentiality_impact
- integrity_impact
- availability_impact
- cvss_vector
- cvss_score

CVSS 由 Python 计算。

## 4. Attack Context

- attacker_profile
- attack_surface
- entry_point
- source
- sink
- attack_path
- trigger_conditions

## 5. Code Evidence

- file_path
- start_line
- end_line
- code_excerpt
- evidence_ids

## 6. Security Controls

- parameter_validation
- sanitizers
- authorization_controls
- authentication_controls
- other_controls

## 7. Impact

- confidentiality
- integrity
- availability
- privilege
- resource
- memory_safety

## 8. Remediation

- root_cause
- remediation
- secure_alternative

## 9. Uncertainty

- assumptions
- unknowns
- unresolved_paths

## 10. Review

当前阶段只允许生成待审核 Finding。

人工状态不能由 Agent 修改。
