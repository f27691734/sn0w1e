"""Opt-in local recording. Authentication headers never enter this module."""
import json
import re
import time

from sqlalchemy import select

from ..llm.adapter import LLMError, OpenAIAdapter
from ..models import AgentRun, AgentTrace

MAX_ENTRY_BYTES = 4 * 1024 * 1024
MAX_RUN_BYTES = 32 * 1024 * 1024
REDACTED = "[REDACTED]"
SENSITIVE = {"authorization", "proxy_authorization", "api_key", "apikey", "x_api_key", "access_token",
             "refresh_token", "password", "client_secret", "cookie", "set_cookie"}
BEARER = re.compile(r"\bBearer\s+[^\s\"'<>\\]+", re.I)
TEXT_SECRET = re.compile(r'''(?i)(["']?(?:authorization|api[_-]?key|x-api-key|access[_-]?token|password)["']?\s*[:=]\s*)(["'])(.*?)(\2)''')


def scrub(value, secrets):
    if isinstance(value, dict):
        return {scrub(str(key), secrets): REDACTED if str(key).lower().replace("-", "_") in SENSITIVE else scrub(item, secrets)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, str):
        # Credentials can also be embedded in JSON strings (messages, arguments,
        # and raw response bodies). Decode these before applying exact matching.
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
                cleaned = scrub(parsed, secrets)
                if cleaned != parsed:
                    return json.dumps(cleaned, ensure_ascii=False)
            except (ValueError, RecursionError):
                pass
        for secret in secrets:
            if secret:
                value = value.replace(secret, REDACTED)
        value = BEARER.sub("Bearer " + REDACTED, value)
        return TEXT_SECRET.sub(lambda m: m[1] + m[2] + REDACTED + m[4], value)
    return value


def encoded(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


class TraceRecorder:
    def __init__(self, factory, run_id, secrets=()):
        self.factory, self.run_id, self.secrets = factory, run_id, tuple(secrets)
        self.model_call = None
        self.exhausted = False

    def write(self, session, run, kind, payload, tool_call_id=None, tool_name=None):
        if not run.trace_enabled or self.exhausted:
            return
        if run.trace_bytes >= MAX_RUN_BYTES:
            run.trace_truncated, self.exhausted = True, True
            return
        safe = scrub(payload, self.secrets)
        body = encoded(safe)
        truncated = len(body) > MAX_ENTRY_BYTES
        if truncated:
            safe = {"notice": "单条记录达到大小上限，仅保存前缀。", "original_bytes": len(body),
                    "preview": body[:min(65536, MAX_ENTRY_BYTES // 4)].decode("utf-8", errors="ignore")}
            body = encoded(safe)
        if run.trace_bytes + len(body) > MAX_RUN_BYTES:
            safe = {"notice": "本次对话记录达到总大小上限，后续内容未保存。"}
            body, truncated = encoded(safe), True
            self.exhausted = True
            if run.trace_bytes + len(body) > MAX_RUN_BYTES:
                run.trace_truncated = True
                return
        run.trace_bytes += len(body)
        run.trace_truncated = run.trace_truncated or truncated
        session.add(AgentTrace(run_id=run.id, kind=kind, model_call=self.model_call,
            tool_call_id=scrub(tool_call_id, self.secrets), tool_name=scrub(tool_name, self.secrets), payload=safe,
            payload_bytes=len(body), truncated=truncated))

    def record(self, kind, payload, **metadata):
        try:
            with self.factory.begin() as session:
                run = session.scalar(select(AgentRun).where(AgentRun.id == self.run_id).with_for_update())
                if run is not None:
                    self.write(session, run, kind, payload, **metadata)
        except Exception:
            raise LLMError("对话记录保存失败，请检查本项目数据库和存储空间。") from None


class ObservedAdapter:
    def __init__(self, adapter, recorder):
        self.adapter, self.recorder = adapter, recorder

    def complete(self, messages, tools):
        started = time.monotonic()

        def observe(kind, payload):
            self.recorder.record(kind, {**payload, "elapsed_ms": round((time.monotonic() - started) * 1000)})

        try:
            if isinstance(self.adapter, OpenAIAdapter):
                return self.adapter.complete(messages, tools, observer=observe)
            observe("model_request", {"format": "adapter", "request": {"messages": messages, "tools": tools}})
            message = self.adapter.complete(messages, tools)
            observe("model_response", {"format": "adapter", "message": message.wire()})
            return message
        except Exception as exc:
            observe("model_error", {"error": str(exc) if isinstance(exc, LLMError) else "模型调用异常。"})
            raise
