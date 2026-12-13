"""Public transport diagnostics contain counts and fixed labels, never model text."""

import json
from pydantic import ValidationError


def response_summary(payload):
    summary = {
        "http_status": payload.get("status_code"),
        "body_complete": payload.get("body_complete"),
    }
    try:
        body = json.loads(payload.get("body", ""))
    except (ValueError, TypeError):
        summary["response_json_valid"] = False
        return summary
    summary["response_json_valid"] = True
    try:
        choice = body.get("choices", [{}])[0]
        message = choice.get("message", {})
        finish = choice.get("finish_reason")
        error = body.get("error", {})
        known = {
            "invalid_request_error",
            "authentication_error",
            "rate_limit_error",
            "context_length_exceeded",
            "insufficient_quota",
            "server_error",
        }
        if isinstance(error, dict) and error:
            summary["remote_error_code"] = (
                error.get("code") if error.get("code") in known else "other"
            )
        summary.update(
            response_envelope_valid=True,
            finish_reason=finish
            if finish
            in {"stop", "tool_calls", "length", "content_filter", "function_call"}
            else "other",
            tool_call_count=len(message.get("tool_calls") or []),
            content_chars=len(message.get("content") or ""),
        )
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        summary["response_envelope_valid"] = False
    return summary


def failure_summary(exc, summary):
    result = dict(summary)
    cause = exc.__context__
    known = {
        "StreamError",
        "ReadTimeout",
        "ConnectTimeout",
        "WriteTimeout",
        "PoolTimeout",
        "ConnectError",
        "ReadError",
        "RemoteProtocolError",
        "JSONDecodeError",
        "ValidationError",
        "ValueError",
        "KeyError",
        "IndexError",
        "TypeError",
        "OSError",
    }
    result["cause"] = (
        type(cause).__name__ if type(cause).__name__ in known else "unknown"
    )
    if isinstance(cause, ValidationError):
        result["validation_errors"] = [
            {"path": ".".join(map(str, item["loc"])), "type": item["type"]}
            for item in cause.errors(include_input=False, include_url=False)[:8]
        ]
    return result


def usage_summary(payload):
    """A missing provider count is unknown. Never publish vendor extensions."""
    try:
        raw = json.loads(payload.get("body", "")).get("usage")
    except (TypeError, ValueError, AttributeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    keys = ["prompt_tokens", "completion_tokens", "total_tokens"]
    result = {key: raw[key] for key in keys if type(raw.get(key)) is int and 0 <= raw[key] < 2**53}
    details = raw.get("prompt_tokens_details")
    cached = details.get("cached_tokens") if isinstance(details, dict) else None
    if type(cached) is int and 0 <= cached <= result.get("prompt_tokens", -1):
        result["cached_tokens"] = cached
    return result


def trace_response(payload):
    """Keep the public assistant message, never provider reasoning extensions."""
    if payload.get("format") != "openai_http":
        return payload
    try:
        body = json.loads(payload["body"])
    except (TypeError, ValueError, KeyError):
        return {**payload, "body": "", "body_omitted": True}
    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items()
                    if not k.lower().startswith(("reasoning", "thinking", "internal_reasoning"))}
        if isinstance(value, list):
            return [strip(v) for v in value]
        return value
    clean = strip(body)
    return payload if clean == body else {**payload, "body": json.dumps(clean, ensure_ascii=False)}
