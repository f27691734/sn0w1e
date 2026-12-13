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
