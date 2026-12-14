"""Bounded OpenAI chat SSE decoder. Never emit partial actions or private deltas."""
import json
import time

from app.strict_json import decode_json
from . import MAX_TOOL_CALLS_PER_RESPONSE


class StreamError(ValueError):
    pass


def _frames(chunks, limit):
    pending = bytearray()
    size = 0
    lines = []
    for chunk in chunks:
        size += len(chunk)
        if size > limit:
            raise StreamError("size")
        pending.extend(chunk)
        start = 0
        while (end := pending.find(b"\n", start)) != -1:
            line = bytes(pending[start:end]).removesuffix(b"\r")
            start = end + 1
            if not line and lines:
                yield b"\n".join(lines)
                lines.clear()
            elif line.startswith(b"data:"):
                lines.append(line[5:].removeprefix(b" "))
        del pending[:start]
    raise StreamError("incomplete")


def assemble(chunks, limit, observe, started):
    content, calls = [], {}
    count = chars = 0
    reason = last = first = None
    usage = {}
    for frame in _frames(chunks, limit):
        if frame.strip() == b"[DONE]":
            if not reason:
                raise StreamError("incomplete")
            break
        packet = decode_json(frame)
        if not isinstance(packet, dict) or packet.get("error"):
            raise StreamError("provider")
        if isinstance(packet.get("usage"), dict):
            usage = {k: v for k, v in packet["usage"].items()
                     if k in ("prompt_tokens", "completion_tokens", "total_tokens")
                     and type(v) is int and 0 <= v < 2**53}
            details = packet["usage"].get("prompt_tokens_details")
            cached = details.get("cached_tokens") if isinstance(details, dict) else None
            if type(cached) is int and 0 <= cached <= usage.get("prompt_tokens", -1):
                usage["prompt_tokens_details"] = {"cached_tokens": cached}
        choices = packet.get("choices")
        if choices == []:
            continue  # Usage trailer
        if not isinstance(choices, list) or len(choices) != 1 or reason:
            raise StreamError("choice")
        choice = choices[0]
        if not isinstance(choice, dict) or choice.get("index", 0) != 0:
            raise StreamError("choice")
        delta = choice.get("delta")
        if not isinstance(delta, dict) or delta.get("role", "assistant") != "assistant":
            raise StreamError("delta")
        text = delta.get("content")
        if text is not None:
            if not isinstance(text, str):
                raise StreamError("text")
            chars += len(text)
            content.append(text)
        for part in delta.get("tool_calls") or []:
            if not isinstance(part, dict):
                raise StreamError("tool")
            idx = part.get("index")
            if type(idx) is int and idx >= MAX_TOOL_CALLS_PER_RESPONSE:
                raise StreamError("tool_batch_limit")
            if type(idx) is not int or idx < 0 or part.get("type", "function") != "function":
                raise StreamError("tool")
            item = calls.setdefault(idx, {"id": None, "name": None, "args": []})
            fn = part.get("function", {})
            if not isinstance(fn, dict):
                raise StreamError("function")
            for key, value in (("id", part.get("id")), ("name", fn.get("name"))):
                if value is None or value == "":
                    continue
                if not isinstance(value, str) or item[key] not in (None, value):
                    raise StreamError("conflicting_identity")
                item[key] = value
            args = fn.get("arguments")
            if args is not None:
                if not isinstance(args, str):
                    raise StreamError("arguments")
                item["args"].append(args)
        reason = choice.get("finish_reason")
        if reason is not None and reason not in ("stop", "tool_calls", "length", "content_filter"):
            raise StreamError("finish")
        count += 1
        now = time.monotonic()
        if first is None:
            first = now
        if observe and (last is None or now - last >= 5):
            observe("model_stream_progress", {
                "chunks": count, "content_chars": chars, "tool_calls": len(calls),
                "elapsed_ms": round((now - started) * 1000),
                "first_chunk_ms": round((first - started) * 1000),
            })
            last = now
    if set(calls) != set(range(len(calls))) or (reason == "tool_calls") != bool(calls):
        raise StreamError("incomplete_tools")
    message = {"role": "assistant", "content": "".join(content) or None, "tool_calls": []}
    for index in range(len(calls)):
        call = calls[index]
        arguments = "".join(call["args"])
        if not call["id"] or not call["name"] or not isinstance(decode_json(arguments), dict):
            raise StreamError("incomplete_tools")
        message["tool_calls"].append({"id": call["id"], "type": "function",
            "function": {"name": call["name"], "arguments": arguments}})
    return json.dumps({"choices": [{"finish_reason": reason, "message": message}],
                       "usage": usage}, ensure_ascii=False).encode()
