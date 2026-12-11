import json
import httpx
from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings
from app.security_agent.gateways.model_gateway import ModelGateway
from app.security_agent.gateways.recon_mock import response as recon_response
from app.security_agent.gateways.threat_mock import response as threat_response
from app.security_agent.schemas.common import ModelIdentity


def wire_phase2(protocol="native", mutator=None):
    calls = []

    def respond(request):
        payload = json.loads(request.content)
        messages = payload["messages"]
        initial = json.loads(
            next(row["content"] for row in messages if row["role"] == "user")
        )
        calls.append((initial, payload))
        result = (threat_response if initial["phase"] == 2 else recon_response)(
            initial, messages
        )
        if mutator:
            result = mutator(result, initial, messages)
        if protocol == "json_actions":
            action = (
                {
                    "action": "tools",
                    "calls": [
                        {
                            "name": call.function.name,
                            "arguments": json.loads(call.function.arguments),
                        }
                        for call in result.tool_calls
                    ],
                }
                if result.tool_calls
                else {
                    "action": "submit_artifacts",
                    "submission": json.loads(result.content),
                }
            )
            message = {"content": json.dumps(action, ensure_ascii=False)}
        else:
            message = result.model_dump(mode="json", exclude_none=True)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls"
                        if message.get("tool_calls")
                        else "stop",
                        "message": message,
                    }
                ]
            },
        )

    config = LLMSettings(
        provider="openai",
        base_url="https://phase2-protocol.invalid/v1",
        model="phase2-wire-fixture",
        api_key="fixture-only-not-secret",
    )
    gateway = ModelGateway(
        ModelIdentity(
            provider="openai",
            model=config.model,
            simulation=False,
            configuration_hash="e" * 64,
        ),
        OpenAIAdapter(config, httpx.MockTransport(respond)),
        protocol,
    )
    return gateway, calls
