# Security Control Mapping

## Objective

识别项目声明或配置的安全控制。

## Controls

- Authentication
- Authorization
- Input Validation
- Sanitization
- Tenant Isolation
- CSRF Protection
- TLS
- Integrity Validation
- Resource Limits
- Rate Limiting
- Audit Logging
- Memory Ownership Controls

## Procedure

通过配置、注解、框架声明和项目元数据识别。

记录：

- control_id
- control_type
- component
- declared_scope
- registration_metadata
- evidence_ids
- effectiveness_status

Effectiveness Status:

- Declared
- Registered
- Unknown
- Not Identified

当前阶段不得将 Declared 直接认定为有效。
