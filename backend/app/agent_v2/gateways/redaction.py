"""Credential redaction for structured and nested JSON wire records."""
import json


def redact(value, secret):
    if not secret:
        return value
    if isinstance(value, dict):
        return {redact(key, secret): redact(item, secret) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item, secret) for item in value]
    if not isinstance(value, str):
        return value
    # An OpenAI response body may contain a JSON string which itself contains
    # structured model output. Redact actual string values at each JSON level.
    try:
        decoded = json.loads(value)
        if isinstance(decoded, (dict, list)):
            return json.dumps(redact(decoded, secret), ensure_ascii=False)
    except (ValueError, TypeError, RecursionError):
        pass
    result = value.replace(secret, "[REDACTED]")
    for ascii_mode in (False, True):
        escaped = secret
        for _ in range(3):
            escaped = json.dumps(escaped, ensure_ascii=ascii_mode)[1:-1]
            result = result.replace(escaped, "[REDACTED]")
    return result
