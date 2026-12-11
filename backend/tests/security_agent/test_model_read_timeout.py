import hashlib
import json

import httpx
import pytest

from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings, settings
from app.security_agent.core.config import ExecutionPolicy
from app.security_agent.core.errors import AgentError
from app.security_agent.gateways.model_gateway import configured_model, PROTOCOL


def configure(monkeypatch):
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("AUDIT_LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("AUDIT_LLM_MODEL", "read-timeout-fixture")
    monkeypatch.setenv("AUDIT_LLM_API_KEY", "secret-test-value")
    monkeypatch.setenv("AUDIT_LLM_TIMEOUT", "60")
    monkeypatch.setenv("AUDIT_LLM_MAX_OUTPUT_TOKENS", "3000")
    monkeypatch.setenv("AUDIT_SECURITY_AGENT_TOOL_PROTOCOL", "native")
    monkeypatch.delenv("AUDIT_LLM_READ_TIMEOUT", raising=False)


def test_new_read_timeout_keeps_legacy_identity_but_endpoint_change_does_not(
    monkeypatch,
):
    configure(monkeypatch)
    policy = ExecutionPolicy()
    old = configured_model("model", policy)
    # Reproduce the pre-patch hash input: no new transport field existed.
    legacy_settings = settings().model_dump(
        mode="json", exclude={"api_key", "read_timeout"}
    )
    legacy_hash = hashlib.sha256(
        json.dumps(
            {
                "settings": legacy_settings,
                "protocol": PROTOCOL,
                "tools": "native",
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    assert old.identity.configuration_hash == legacy_hash
    monkeypatch.setenv("AUDIT_LLM_READ_TIMEOUT", "600")
    updated = configured_model("model", policy)
    assert updated.identity == old.identity
    assert updated.adapter.config.read_timeout == 600
    monkeypatch.setenv("AUDIT_LLM_BASE_URL", "https://different.invalid/v1")
    assert configured_model("model", policy).identity != old.identity


def test_adapter_overrides_only_read_wait_and_passes_effective_timeout():
    def respond(request):
        assert request.extensions["timeout"] == {
            "connect": 30,
            "read": 600,
            "write": 30,
            "pool": 30,
        }
        return httpx.Response(
            200,
            json={"choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]},
        )

    config = LLMSettings(
        provider="openai",
        base_url="https://model.invalid/v1",
        model="fixture",
        read_timeout=600,
    )
    assert (
        OpenAIAdapter(config, httpx.MockTransport(respond)).complete([], []).content
        == "ok"
    )


@pytest.mark.parametrize("seconds", ["0", "601", "invalid"])
def test_invalid_override_rejected(monkeypatch, seconds):
    configure(monkeypatch)
    monkeypatch.setenv("AUDIT_LLM_READ_TIMEOUT", seconds)
    with pytest.raises(AgentError, match="model_configuration_invalid"):
        configured_model("model", ExecutionPolicy())


@pytest.mark.parametrize("read_timeout, attempts", [(None, 2), (60, 2), (600, 1)])
def test_long_wait_does_not_repeat_transport_retries(
    monkeypatch, read_timeout, attempts
):
    configure(monkeypatch)
    if read_timeout:
        monkeypatch.setenv("AUDIT_LLM_READ_TIMEOUT", str(read_timeout))
    model = configured_model("model", ExecutionPolicy())
    calls, reserved, events = [], [], []

    def timeout(request):
        calls.append(request)
        raise httpx.ReadTimeout("private model URL and credential", request=request)

    model.adapter.transport = httpx.MockTransport(timeout)
    with pytest.raises(AgentError, match="model_request_failed"):
        model.complete(
            [],
            [],
            ExecutionPolicy(),
            lambda: reserved.append(True),
            lambda kind, data: events.append((kind, data)),
        )
    assert len(calls) == len(reserved) == attempts
    diagnostics = [data for kind, data in events if kind == "model_call_failed"]
    assert all(
        data["cause"] == "ReadTimeout"
        and data["read_timeout_seconds"] == (read_timeout or 60)
        for data in diagnostics
    )
    assert diagnostics[-1]["attempt"] == attempts
    assert "private model" not in str(diagnostics)
