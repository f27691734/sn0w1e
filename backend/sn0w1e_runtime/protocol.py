"""Bounded stream-json inspection for the fixed R0 document probe."""

import json
import re
from collections import Counter
from uuid import UUID


class Failure(Exception):
    """Only constant, non-sensitive error codes may leave the probe."""


def object_only(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Failure("duplicate_key")
        result[key] = value
    return result


def decode(raw):
    try:
        obj = json.loads(raw, object_pairs_hook=object_only)
    except (ValueError, RecursionError):
        raise Failure("invalid_json") from None
    if not isinstance(obj, dict):
        raise Failure("invalid_object")
    return obj


def category(raw):
    text = raw.lower()
    if re.search(rb"(?<![a-z0-9-])401(?![a-z0-9-])", text) or any(
        s in text
        for s in (
            b"unauthorized",
            b"not logged in",
            b"authentication",
            b"please log in",
            b"login required",
            b"invalid api key",
        )
    ):
        return "auth_error"
    if b"rate limit" in text or b"too many requests" in text:
        return "rate_limited"
    if b"certificate" in text:
        return "certificate_error"
    if b"unknown option" in text:
        return "unsupported_option"
    if b"permission denied" in text:
        return "permission_error"
    return None


class Stream:
    def __init__(self, session=None, notify=lambda kind: None):
        self.session = session
        self.notify = notify
        self.counts = Counter()
        self.usage = {}
        self.answer = None
        self.model = None
        self.text_seen = False

    def ingest(self, raw):
        data = decode(raw)
        kind = data.get("type")
        if kind not in (
            "assistant",
            "system",
            "user",
            "result",
            "stream_event",
            "rate_limit_event",
        ):
            kind = "unknown"
        self.counts[kind] += 1
        if self.counts[kind] == 1:
            self.notify(kind)
        if self.answer is not None:
            raise Failure("event_after_result")
        for field in ("session_id", "sessionId"):
            if field in data:
                try:
                    sid = str(UUID(str(data[field])))
                except ValueError:
                    raise Failure("invalid_session") from None
                if self.session and sid != self.session:
                    raise Failure("session_changed")
                self.session = sid
        if kind == "system" and data.get("subtype") == "init":
            model = data.get("model")
            if isinstance(model, str) and re.fullmatch(r"[a-zA-Z0-9_./:+-]{1,100}", model):
                self.model = model
        if kind == "stream_event":
            event = data.get("event")
            delta = event.get("delta") if isinstance(event, dict) else None
            if isinstance(delta, dict) and delta.get("type") == "text_delta" and delta.get("text"):
                self.text_seen = True
        if kind == "assistant":
            message = data.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if isinstance(content, list) and any(isinstance(b, dict) and b.get("type") == "text"
                                                 and b.get("text") for b in content):
                self.text_seen = True
        if kind == "system" and data.get("subtype") == "init" and data.get("tools"):
            raise Failure("tools_not_disabled")
        if kind in ("assistant", "user", "stream_event"):
            stack = [data]
            while stack:
                node = stack.pop()
                if isinstance(node, dict):
                    if node.get("type") in (
                        "tool_use",
                        "tool_result",
                        "server_tool_use",
                    ):
                        raise Failure("unexpected_tool")
                    stack.extend(node.values())
                elif isinstance(node, list):
                    stack.extend(node)
        if kind == "unknown" or kind == "rate_limit_event":
            if data.get("type") == "error":
                raise Failure(category(raw) or "error_event")
            return False
        if kind == "result":
            if (
                data.get("is_error") is not False
                or data.get("subtype", "success") != "success"
            ):
                raise Failure(category(raw) or "result_error")
            if not isinstance(data.get("result"), str) or not data["result"].strip():
                raise Failure("empty_result")
            self.answer = data["result"].strip()
            # Only the final summary counts. Never add per-chunk and final usage.
            usage = data.get("usage")
            if isinstance(usage, dict):
                for name in (
                    "input_tokens",
                    "output_tokens",
                    "cache_read_input_tokens",
                    "cache_creation_input_tokens",
                ):
                    val = usage.get(name)
                    if type(val) is int and 0 <= val < 2**53:
                        self.usage[name] = val
        return kind in ("result", "assistant") or (
            kind == "stream_event"
            and isinstance(data.get("event"), dict)
            and data["event"].get("type") == "content_block_delta"
        )

    def validate(self, title, resume=False):
        if self.answer is None:
            raise Failure("missing_result")
        if resume:
            if self.answer != title:
                raise Failure("recall_mismatch")
            return
        match = re.fullmatch(r"```(?:json)?\s*(\{.*\})\s*```", self.answer, re.S | re.I)
        obj = decode(match[1] if match else self.answer)
        if obj != {"title": title, "count": 2} or type(obj.get("count")) is not int:
            raise Failure("answer_mismatch")
