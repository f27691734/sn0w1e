"""Byte accounting and deterministic, session-local history reduction.

All sizing uses exactly the envelope sent to the gateway's admission check.
Never remove or reorder tool pairs, never turn a receipt into new evidence.
"""
import json

from ..schemas.common import ResultStatus, ToolResult


def encoded_size(value):
    return len(json.dumps(value, ensure_ascii=False).encode())


def wire_size(messages, tools):
    return encoded_size({"messages": messages, "tools": tools})


def _shorten(message):
    if message.get("role") == "assistant" and message.get("tool_calls"):
        calls = []
        for call in message["tool_calls"]:
            function = call["function"]
            if len(function["arguments"].encode()) > 1024:
                summary = {"_history": "arguments omitted"}
                # Keep the batch identities, never the full authored prose. The
                # paired receipt says whether this batch was actually accepted.
                if function["name"] == "submit_audit_plan":
                    try:
                        args = json.loads(function["arguments"])
                        summary["items"] = [{"seed_id": row["seed_id"]} for row in args["items"]]
                    except (ValueError, TypeError, KeyError):
                        pass  # Malformed input was already rejected by the registry.
                function = {**function, "arguments": json.dumps(summary)}
            calls.append({**call, "function": function})
        return {**message, "tool_calls": calls, "content": None}
    if message.get("role") != "tool":
        return message
    try:
        result = ToolResult.model_validate_json(message["content"])
    except ValueError:
        return message
    if result.status not in {ResultStatus.complete, ResultStatus.paginated}:
        return message
    # Keep non-repeatable receipts, planning inputs, and the shared profile.
    if result.tool_id in {
        "get_recon_summary", "get_component_metadata", "get_project_profile",
        "get_audit_overview", "get_audit_planning_inputs", "find_security_controls",
        "publish_threat_model", "publish_audit_bundle", "submit_audit_plan",
        "submit_project_profile", "submit_threat_context", "write_artifact",
        "append_file_inventory", "append_coverage_ledger", "append_finding_records",
    }:
        return message
    data = {key: result.data[key] for key in (
        "artifact_id", "path", "next_offset", "next_cursor", "total",
        "evidence_id", "revision", "content_hash",
    ) if key in result.data}
    if result.data.get("history_compacted"):
        return message
    data["history_compacted"] = True
    # Use only identifiers already disclosed in this exact result. The original
    # receipt ledger (including read windows) remains authoritative.
    receipt = result.model_copy(update={
        "data": data,
        "limitations": (*result.limitations, "历史摘要，正文已省略。需要原文时按原参数重新读取。"),
    })
    return {**message, "content": receipt.model_dump_json(exclude_defaults=True)}


def reduce_history(messages, total, ceiling, observe):
    """Edit only *previous* turns. The current batch must remain fully visible."""
    if total <= ceiling:
        return total
    latest = max((i for i, m in enumerate(messages) if m["role"] == "assistant"), default=0)
    before = total
    changed = 0
    for i in range(2, latest):
        old = messages[i]
        if encoded_size(old) < 512:
            continue
        replacement = _shorten(old)
        saved = encoded_size(old) - encoded_size(replacement)
        if saved <= 0:
            continue
        messages[i] = replacement
        total -= saved
        changed += 1
        # Leave space for subsequent pages rather than editing on every call.
        if total <= ceiling * 0.82:
            break
    if changed and observe:
        observe("context_compacted", {
            "messages_reduced": changed, "bytes_saved": before - total,
            "bytes_after": total, "budgets_reset": False,
        })
    return total


def bounded_result(result, messages, tools, policy, *, measure=wire_size, observe=None, pending_calls=()):
    encoded = result.model_dump_json()
    wire = {"role": "tool", "tool_call_id": result.call_id, "content": encoded}
    # Preserve room for a minimal, paired response for every remaining call.
    # IDs occur both in the outer wire envelope and in the serialized receipt.
    reserve = sum(512 + 2 * len(c["id"]) + len(c["function"]["name"]) for c in pending_calls)
    ceiling = policy.context_bytes - max(2000, reserve)
    reason = None
    if len(encoded.encode()) > policy.tool_result_bytes:
        reason = "tool_result_limit"
    else:
        total = measure([*messages, wire], tools)
        if reduce_history(messages, total, ceiling, observe) > ceiling:
            reason = "context_limit"
    if reason:
        # Never grant receipts for a result the model could not see.
        result = ToolResult(
            tool_id=result.tool_id, call_id=result.call_id,
            status=ResultStatus.truncated, error_code=result.error_code,
            data={"execution_status": result.status.value, "delivery_limit": reason},
            limitations=("交付受限，无新增证据。写操作请先核对已保存状态，读取操作请缩小范围。",),
        )
        wire["content"] = result.model_dump_json(exclude_defaults=True)
    return wire, result
