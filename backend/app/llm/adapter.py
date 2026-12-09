from typing import Any, Protocol
import json
import ssl

import httpx
from pydantic import BaseModel, Field, ValidationError

from .config import LLMSettings

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class LLMError(RuntimeError):
    pass


class FunctionCall(BaseModel):
    name: str = Field(max_length=100, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    arguments: str = Field(max_length=16000)


class ToolCall(BaseModel):
    id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.:-]+$")
    type: str = "function"
    function: FunctionCall


class ModelMessage(BaseModel):
    role: str = "assistant"
    content: str | None = Field(default=None, max_length=64000)
    tool_calls: list[ToolCall] = Field(default_factory=list, max_length=4)

    def wire(self):
        data = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            data["tool_calls"] = [call.model_dump() for call in self.tool_calls]
        return data


class LLMAdapter(Protocol):
    def complete(self, messages: list[dict], tools: list[dict]) -> ModelMessage: ...


class OpenAIAdapter:
    def __init__(self, config: LLMSettings, transport=None):
        self.config, self.transport = config, transport

    def complete(self, messages, tools, *, observer=None):
        config = self.config
        headers = {"Content-Type": "application/json"}
        if config.api_key.get_secret_value():
            headers["Authorization"] = "Bearer " + config.api_key.get_secret_value()
        payload: dict[str, Any] = {
            "model": config.model, "messages": messages, "temperature": 0,
            "max_tokens": config.max_output_tokens, "stream": False,
        }
        if tools:
            payload.update(tools=tools, tool_choice="auto")
        if config.json_mode:
            payload["response_format"] = {"type": "json_object"}
        if observer:
            observer("model_request", {"format": "openai_http", "request": payload})
        try:
            verify = ssl.create_default_context(cafile=config.ca_bundle) if config.ca_bundle else True
            with httpx.Client(timeout=config.timeout, follow_redirects=False, trust_env=False,
                              verify=verify, transport=self.transport) as client:
                with client.stream("POST", config.base_url.rstrip("/") + "/chat/completions",
                                   headers=headers, json=payload) as response:
                    if response.status_code != 200 and observer is None:
                        raise LLMError(f"模型接口返回 HTTP {response.status_code}，请检查部署配置。")
                    body = bytearray()
                    complete = False
                    try:
                        for chunk in response.iter_bytes():
                            remaining = MAX_RESPONSE_BYTES - len(body)
                            body.extend(chunk[:remaining])
                            if len(chunk) > remaining:
                                raise LLMError("模型响应超过大小限制。")
                        complete = True
                    finally:
                        if observer:
                            observer("model_response", {"format": "openai_http", "status_code": response.status_code,
                                "body": bytes(body).decode("utf-8", errors="replace"), "body_complete": complete})
                    if response.status_code != 200:
                        raise LLMError(f"模型接口返回 HTTP {response.status_code}，请检查部署配置。")
            result = json.loads(body)
            choice = result["choices"][0]
            if choice.get("finish_reason") not in {"stop", "tool_calls"}:
                raise LLMError("模型输出未完整结束。请调整输出预算。")
            message = ModelMessage.model_validate(choice["message"])
            if not message.content and not message.tool_calls:
                raise LLMError("模型返回空响应。")
            if any(call.type != "function" for call in message.tool_calls):
                raise LLMError("模型返回不支持的工具类型。")
            return message
        except LLMError:
            raise
        except (httpx.HTTPError, OSError, ValueError, KeyError, IndexError, TypeError, ValidationError) as exc:
            # Never expose request headers, URLs, credentials or remote error bodies.
            raise LLMError("模型请求失败或响应格式无效，请检查 Agent Worker 配置与网络。") from None


class MockAdapter:
    def complete(self, messages, tools):
        initial = json.loads(messages[1]["content"])
        if not any(message.get("role") == "tool" for message in messages) and initial["candidates"]:
            return ModelMessage(tool_calls=[ToolCall(id="mock-context", function=FunctionCall(
                name="get_context", arguments=json.dumps({"candidate_id": initial["candidates"][0]["id"]}),
            ))])
        return ModelMessage(content=json.dumps({
            "summary": "Mock 模式已验证工作流与证据绑定，所有候选仍需人工判断。",
            "assessments": [{
                "candidate_id": item["id"], "verdict": "needs_review", "confidence": 0,
                "severity": item["severity"], "rationale": "Mock Adapter 未进行真实模型分析。",
                "recommendation": "接入内部模型后重新审计，并结合原始证据人工审核。",
                "evidence_ids": item["evidence_ids"],
            } for item in initial["candidates"]],
        }, ensure_ascii=False))


def get_adapter(config: LLMSettings) -> LLMAdapter:
    return MockAdapter() if config.provider == "mock" else OpenAIAdapter(config)
