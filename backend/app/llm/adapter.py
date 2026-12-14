from typing import Any, Protocol
from app.strict_json import decode_json
import ssl
import time

from . import MAX_TOOL_CALLS_PER_RESPONSE
from .stream import assemble

import httpx
from pydantic import BaseModel, Field, ValidationError

from .config import LLMSettings

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class LLMError(RuntimeError):
    def __init__(self, message, *, reason=None):
        self.reason = reason
        super().__init__(message)


class FunctionCall(BaseModel):
    name: str = Field(max_length=100, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    arguments: str = Field(max_length=48000)


class ToolCall(BaseModel):
    id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.:-]+$")
    type: str = "function"
    function: FunctionCall


class ModelMessage(BaseModel):
    role: str = "assistant"
    content: str | None = Field(default=None, max_length=64000)
    tool_calls: list[ToolCall] = Field(default_factory=list, max_length=MAX_TOOL_CALLS_PER_RESPONSE)

    def wire(self):
        data = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            data["tool_calls"] = [call.model_dump() for call in self.tool_calls]
        return data


class LLMAdapter(Protocol):
    def complete(self, messages: list[dict], tools: list[dict]) -> ModelMessage: ...


class OpenAIAdapter:
    def __init__(self, config: LLMSettings, transport=None, *, stream=False):
        self.stream = stream
        self.config, self.transport = config, transport

    def complete(self, messages, tools, *, observer=None):
        config = self.config
        headers = {"Content-Type": "application/json"}
        if config.api_key.get_secret_value():
            headers["Authorization"] = "Bearer " + config.api_key.get_secret_value()
        payload: dict[str, Any] = {
            "model": config.model, "messages": messages, "temperature": 0,
            "max_tokens": config.max_output_tokens, "stream": self.stream,
        }
        if tools:
            payload.update(tools=tools, tool_choice="auto")
        if config.json_mode:
            payload["response_format"] = {"type": "json_object"}
        if observer:
            observer("model_request", {"format": "openai_http", "request": payload})
        started = time.monotonic()
        try:
            verify = ssl.create_default_context(cafile=config.ca_bundle) if config.ca_bundle else True
            timeout = httpx.Timeout(config.timeout, read=config.read_timeout or config.timeout)
            with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                              verify=verify, transport=self.transport) as client:
                with client.stream("POST", config.base_url.rstrip("/") + "/chat/completions",
                                   headers=headers, json=payload) as response:
                    if response.status_code != 200 and observer is None:
                        raise LLMError(f"模型接口返回 HTTP {response.status_code}，请检查部署配置。")
                    body = bytearray()
                    complete = False
                    sse = (response.status_code == 200 and self.stream and
                           response.headers.get("content-type", "").split(";")[0].strip().lower() == "text/event-stream")
                    try:
                        if sse:
                            body.extend(assemble(response.iter_bytes(), MAX_RESPONSE_BYTES, observer, started))
                        else:
                            for chunk in response.iter_bytes():
                                remaining = MAX_RESPONSE_BYTES - len(body)
                                body.extend(chunk[:remaining])
                                if len(chunk) > remaining:
                                    raise LLMError("模型响应超过大小限制。", reason="response_too_large")
                        complete = True
                    finally:
                        if observer:
                            observer("model_response", {"format": "openai_http", "status_code": response.status_code,
                                "body": bytes(body).decode("utf-8", errors="replace"), "body_complete": complete,
                                "transport": "sse_assembled" if sse else "json"})
                    if response.status_code != 200:
                        raise LLMError(f"模型接口返回 HTTP {response.status_code}，请检查部署配置。")
            result = decode_json(body)
            choices = result.get("choices") if isinstance(result, dict) and not result.get("error") else None
            if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
                raise LLMError("模型响应结构异常。", reason="invalid_envelope")
            choice = choices[0]
            finish = choice.get("finish_reason")
            if finish not in ("stop", "tool_calls"):
                raise LLMError("模型输出未完整结束。", reason="incomplete_output")
            message = ModelMessage.model_validate(choice.get("message"))
            if message.role != "assistant" or choice.get("index", 0) != 0:
                raise LLMError("模型响应角色或序号无效。", reason="invalid_envelope")
            if (finish == "tool_calls") != bool(message.tool_calls):
                raise LLMError("结束原因与工具请求不一致。", reason="inconsistent_finish")
            if not (message.content or "").strip() and not message.tool_calls:
                raise LLMError("模型返回空响应。", reason="empty_output")
            if any(call.type != "function" for call in message.tool_calls):
                raise LLMError("模型返回不支持的工具类型。", reason="unsupported_tool_type")
            return message
        except LLMError:
            raise
        except (httpx.HTTPError, OSError, ValueError, KeyError, IndexError, TypeError, ValidationError) as exc:
            # Never expose request headers, URLs, credentials or remote error bodies.
            raise LLMError("模型请求失败或响应格式无效，请检查 Agent Worker 配置与网络。") from None
