"""New core transport boundary. The legacy candidate Mock is never used."""
import hashlib
import json
import os
import random
import time
from uuid import uuid4

from pydantic import Field, ValidationError
from billiard.exceptions import SoftTimeLimitExceeded
from sqlalchemy.exc import SQLAlchemyError

from app.strict_json import InvalidJSON, decode_json
from app.llm import MAX_TOOL_CALLS_PER_RESPONSE

from app.llm.adapter import FunctionCall, LLMError, ModelMessage, OpenAIAdapter, ToolCall
from app.llm.config import settings

from ..core.errors import AgentError
from ..core.context_manager import encoded_size, wire_size
from ..schemas.common import Contract, ModelIdentity
from ..schemas.json_payload import json_payload, remove_trailing_commas
from .model_diagnostics import response_summary, failure_summary, trace_response, usage_summary


PROTOCOL = "security-agent-artifacts/1.0"
ACTION_POLICY = """工具协议为 JSON actions。只返回一个 JSON 对象。
调用工具：{"action":"tools","calls":[{"name":"已授权工具名","arguments":{}}]}。
提交结构化结果：{"action":"submit_artifacts","submission":符合当前用户消息 submission_schema 的阶段或子任务对象}。
工具请求仍须由 Python 批准。禁止输出或执行 Python、Shell、网络指令。"""


class ActionCall(Contract):
    name: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$", max_length=100)
    arguments: dict


class Action(Contract):
    action: str = Field(pattern=r"^(tools|submit_artifacts)$")
    calls: tuple[ActionCall, ...] = Field(default=(), max_length=MAX_TOOL_CALLS_PER_RESPONSE)
    submission: dict | None = None


def clean(value, credential=""):
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if str(key).lower() in {"authorization", "api_key", "apikey", "password"}
            else clean(item, credential) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [clean(item, credential) for item in value]
    if isinstance(value, str) and credential:
        variants = {credential}
        for _ in range(3):
            variants.update(json.dumps(item, ensure_ascii=ascii_only)[1:-1] for item in tuple(variants) for ascii_only in (True, False))
        for secret in sorted(variants, key=len, reverse=True):
            value = value.replace(secret, "[REDACTED]")
    return value


class CoreMock:
    """Exercise metadata tools and the completion gate; never invent audit output."""
    def complete(self, messages, tools):
        request = json.loads(next(item["content"] for item in messages if item["role"] == "user"))
        if request.get("phase") == 3:
            from .audit_mock import response
            return response(request,messages)
        if request.get("phase") == 2:
            from .threat_mock import response
            return response(request, messages)
        if request.get("execution_kind") in {"information_collection", "threat_surface", "full_audit"}:
            from .recon_mock import response
            return response(request, messages)
        if request.get("artifact_contract"):
            from .artifact_mock import response
            return response(request, messages)
        results = [json.loads(item["content"]) for item in messages if item["role"] == "tool"]
        page = next((item for item in reversed(results) if item["tool_id"] == "list_repository_files"), None)
        if page is None or page.get("next_cursor"):
            arguments = {"limit": 20, **({"cursor": page["next_cursor"]} if page else {})}
            return ModelMessage(tool_calls=[ToolCall(id="mock-" + uuid4().hex,
                function=FunctionCall(name="list_repository_files", arguments=json.dumps(arguments)))])
        return ModelMessage(content=json.dumps({"operation_id": request["operation_id"], "session_id": request["session_id"],
            "phase": request["phase"], "simulation": True,
            "artifact_paths": [f"stages/phase-{request['phase']}/project-profile.md"]}))


class ModelGateway:
    def __init__(self, identity, adapter, tool_protocol="native"):
        if tool_protocol not in {"native", "json_actions"}:
            raise AgentError("model_tool_protocol_invalid")
        self.identity, self.adapter, self.tool_protocol = identity, adapter, tool_protocol
        self.credential = adapter.config.api_key.get_secret_value() if isinstance(adapter, OpenAIAdapter) else ""

    def sanitized(self, value):
        return clean(value, self.credential)

    def envelope(self, messages, definitions):
        wire_messages = list(messages)
        wire_tools = definitions
        if self.tool_protocol == "json_actions":
            wire_messages = [{"role": "system", "content": ACTION_POLICY + "\n已授权工具：" + json.dumps(definitions, ensure_ascii=False)}, *wire_messages]
            wire_tools = []
        return wire_messages, wire_tools

    def measure(self, messages, definitions):
        return wire_size(*self.envelope(messages, definitions))

    def complete(self, messages, definitions, policy, reserve, observe):
        wire_messages, wire_tools = self.envelope(messages, definitions)
        total = wire_size(wire_messages, wire_tools)
        history = encoded_size(messages)
        tools = encoded_size(definitions)
        report = {
            "protocol": self.tool_protocol, "message_bytes": history,
            "definition_bytes": tools, "envelope_bytes": total - history - tools,
            "total_bytes": total, "budget_bytes": policy.context_bytes,
            "remaining_bytes": policy.context_bytes - total,
        }
        if total > policy.context_bytes:
            observe("model_call_failed", {**report, "cause": "context_limit", "sent": False})
            raise AgentError("model_context_budget_exhausted")
        observe("context_measured", report)
        if isinstance(self.adapter, OpenAIAdapter) and self.adapter.config.max_output_tokens > policy.max_output_tokens:
            raise AgentError("model_output_budget_mismatch")
        read_timeout = None
        retries = policy.max_transient_retries
        if isinstance(self.adapter, OpenAIAdapter):
            read_timeout = self.adapter.config.read_timeout or self.adapter.config.timeout
            # Long requests use one transport attempt; worker/lease limits are derived separately.
            if read_timeout > 60:
                retries = 0
        for attempt in range(retries + 1):
            reserve()
            status = None
            diagnostic = {}
            started = time.monotonic()
            def observer(kind, payload):
                nonlocal status, diagnostic
                if kind == "model_response":
                    status = payload.get("status_code")
                    diagnostic = response_summary(payload)
                    if isinstance(self.adapter, OpenAIAdapter):
                        observe("model_transport", {
                            "usage": usage_summary(payload), "http_status": status,
                            "elapsed_ms": round((time.monotonic() - started) * 1000),
                            "transport": payload.get("transport", "json"),
                            "complete": bool(payload.get("body_complete")),
                            "finish_reason": diagnostic.get("finish_reason"),
                        })
                        payload = trace_response(payload)
                    if isinstance(self.adapter, OpenAIAdapter) and self.adapter.stream:
                        observe("model_stream_finished", {"transport": payload.get("transport"),
                            "body_complete": payload.get("body_complete"),
                            "elapsed_ms": round((time.monotonic() - started) * 1000)})
                observe(kind, self.sanitized(payload))
            try:
                if isinstance(self.adapter, OpenAIAdapter):
                    result = self.adapter.complete(wire_messages, wire_tools, observer=observer)
                else:
                    observer("model_request", {"messages": wire_messages, "tools": wire_tools})
                    result = self.adapter.complete(wire_messages, wire_tools)
                    observer("model_response", result.model_dump(mode="json"))
                result = ModelMessage.model_validate(self.sanitized(result.model_dump(mode="json")))
            except LLMError as exc:
                failure = failure_summary(exc, diagnostic)
                transient = status in {408, 429, 500, 502, 503, 504} or (
                    (status is None or status == 200) and
                    failure["cause"] in {
                        "ReadTimeout", "ConnectTimeout", "WriteTimeout", "PoolTimeout",
                        "ConnectError", "ReadError", "RemoteProtocolError",
                    })
                correction = ("tool_batch_limit" if status == 200 and
                              failure.get("reason") == "tool_batch_limit" else None)
                observe("model_call_failed", {**failure, "attempt": attempt + 1,
                    "read_timeout_seconds": read_timeout, "automatic_retries": retries,
                    "transient": transient, "will_retry_transport": transient and attempt < retries,
                    "elapsed_seconds": round(time.monotonic() - started, 2)})
                if not transient or attempt == retries:
                    raise AgentError("model_request_failed", retryable=transient, correction=correction) from None
                delay = min(4.0, 0.25 * 2**attempt + random.uniform(0, 0.25))
                observe("model_retry", {"attempt": attempt + 1, "status_code": status,
                                         "delay_ms": round(delay * 1000)})
                time.sleep(delay)
                continue
            except (AgentError, SoftTimeLimitExceeded, SQLAlchemyError):
                raise
            except Exception:
                observe("model_call_failed", {"cause": "adapter_error", "attempt": attempt + 1})
                raise AgentError("model_response_invalid") from None
            if self.tool_protocol == "json_actions":
                try:
                    payload = json_payload(result.content or "")
                    cleaned = remove_trailing_commas(payload)
                    action = Action.model_validate(decode_json(cleaned))
                    if cleaned != payload:
                        if action.action != "submit_artifacts":
                            raise InvalidJSON("json_invalid")
                        observe("output_format_normalized", {"format": "trailing_separator"})
                    if result.tool_calls:
                        raise ValueError()
                    if action.action == "tools":
                        if not action.calls or action.submission is not None:
                            raise ValueError()
                        return ModelMessage(tool_calls=[ToolCall(id="action-" + uuid4().hex,
                            function=FunctionCall(name=call.name, arguments=json.dumps(call.arguments, ensure_ascii=False))) for call in action.calls])
                    if action.calls or action.submission is None:
                        raise ValueError()
                    return ModelMessage(content=json.dumps(action.submission, ensure_ascii=False))
                except (TypeError, ValueError) as exc:
                    reason = "invalid_action"
                    correction = None
                    if isinstance(exc, InvalidJSON):
                        reason = str(exc)
                        if reason == "json_invalid":
                            correction = reason
                    elif isinstance(exc, ValidationError) and any(
                        item["loc"] == ("calls",) and item["type"] == "too_long"
                        for item in exc.errors(include_input=False, include_url=False)
                    ):
                        reason = correction = "tool_batch_limit"
                    observe("model_call_failed", {**diagnostic, "cause": "action_validation",
                        "reason": reason, "attempt": attempt + 1, "protocol": self.tool_protocol,
                        "elapsed_seconds": round(time.monotonic() - started, 2),
                        **({"limit": MAX_TOOL_CALLS_PER_RESPONSE} if correction == "tool_batch_limit" else {})})
                    raise AgentError("model_action_invalid", correction=correction) from None
            return result
        raise AgentError("model_request_failed")


def configured_model(mode, policy):
    if mode == "simulation":
        return ModelGateway(ModelIdentity(provider="mock", model="security-agent-core-mock", simulation=True,
            protocol=PROTOCOL, configuration_hash=hashlib.sha256(PROTOCOL.encode()).hexdigest()), CoreMock())
    try:
        config = settings()
    except ValueError:
        raise AgentError("model_configuration_invalid") from None
    if config.provider != "openai":
        raise AgentError("model_not_configured")
    protocol = os.getenv("AUDIT_SECURITY_AGENT_TOOL_PROTOCOL", "native")
    config = config.model_copy(update={"max_output_tokens": min(config.max_output_tokens, policy.max_output_tokens)})
    # Read timeout is transport-only. Excluding it also preserves pre-existing
    # configuration hashes/checkpoints when this field was not yet present.
    public = {"settings": config.model_dump(mode="json", exclude={"api_key", "read_timeout"}), "protocol": PROTOCOL, "tools": protocol}
    identity = ModelIdentity(provider="openai", model=config.model, simulation=False, protocol=PROTOCOL,
        configuration_hash=hashlib.sha256(json.dumps(public, sort_keys=True).encode()).hexdigest())
    return ModelGateway(identity, OpenAIAdapter(config, stream=os.getenv("AUDIT_LLM_STREAM", "false").lower() == "true"), protocol)
