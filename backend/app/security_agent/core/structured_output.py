"""Uniform validation for model-authored task results and stage manifests.

Keep the model output out of public errors. Only recoverable formatting issues
can request a new turn. A mismatched identity cannot be repaired by substitution.
"""
from pydantic import ValidationError

from app.strict_json import InvalidJSON, decode_json

from ..schemas.common import StageSubmission
from ..schemas.json_payload import json_payload, remove_trailing_commas
from ..schemas.submission_envelope import status_submission
from .errors import AgentError

_TASK_ERRORS = {
    1: "recon_task_output_invalid",
    2: "threat_task_output_invalid",
    3: "audit_task_output_invalid",
}


def _schema_issues(exc, schema):
    # Unknown JSON keys themselves may contain private text.
    for item in exc.errors(include_input=False, include_url=False)[:8]:
        field = next(iter(item["loc"]), None)
        yield {"path": field if field in schema.model_fields else "submission", "type": item["type"]}


def validate_output(raw, state, simulation, task_schema, task_context, expected, observe):
    schema = task_schema or StageSubmission
    error_code = _TASK_ERRORS[int(state.phase)] if task_schema else "stage_submission_invalid"
    scope = {
        "operation_id": str(state.operation_id),
        "session_id": str(state.session_id),
        "phase": int(state.phase),
        "simulation": simulation,
    }
    payload = json_payload(raw)
    if not task_schema and expected and payload == raw:
        normalized = status_submission(raw, expected)
        if normalized is not None:
            payload = normalized
            observe("stage_submission_normalized", {"format": "status_then_json"})

    def reject(issues, correction=None):
        issues = tuple(issues)
        if not task_schema:
            observe("stage_submission_rejected", {"issues": [
                {"field": item["path"], "type": item["type"]} for item in issues
            ]})
        error = AgentError(error_code, correction=correction)
        error.validation_errors = issues
        raise error from None

    if "," in payload:
        cleaned = remove_trailing_commas(payload)
        if cleaned != payload:
            payload = cleaned
            observe("output_format_normalized", {"format": "trailing_separator"})
    try:
        value = decode_json(payload)
    except InvalidJSON as exc:
        reason = str(exc)
        reject([{"path": "submission", "type": reason}],
               correction=reason if reason == "json_invalid" else None)
    if not isinstance(value, dict):
        reject([{"path": "submission", "type": "object_required"}])
    if task_schema and task_context:
        scope["task_id"] = task_context["task_id"]
    mismatched = [
        {"path": key, "type": "scope_mismatch"} for key, actual in scope.items()
        if key in value and (type(value[key]) is not type(actual) or value[key] != actual)
    ]
    if mismatched:
        reject(mismatched)
    try:
        if task_schema and task_context:
            return schema.model_validate({**value, **scope})
        result = schema.model_validate_json(payload)
    except ValidationError as exc:
        issues = tuple(_schema_issues(exc, schema))
        recoverable = all(e["type"] in {"missing", "list_type", "tuple_type", "string_type"}
                          for e in exc.errors(include_input=False, include_url=False))
        reject(issues, correction="schema_format" if recoverable else None)
    # A short path list may omit read-only files. Only expand a strict subset
    # after every frozen path has an actual draft. Validation is still mandatory.
    if expected and set(result.artifact_paths) < set(expected.artifact_paths):
        observe("stage_submission_normalized", {"format": "persisted_paths"})
        return expected
    return result
