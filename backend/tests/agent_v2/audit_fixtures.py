"""Deterministic OpenAI wire fixtures, never a claim about real model quality."""
import json
from uuid import UUID

import httpx

from app.agent_v2.baseline.contracts import ModelIdentity
from app.agent_v2.gateways.audit_model import AuditMockAdapter, AuditModelGateway
from app.agent_v2.audit.tools import references
from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings


MULTIPATH = {
    "api.py": "from service import execute\ndef public():\n execute(input())\ndef admin():\n execute(input())\n",
    "service.py": "import os\ndef execute(value):\n os.system(value)\n",
    "low.py": "def arithmetic(value):\n return value + 1\n",
}


def protocol_gateway(mutator=None, explore=False, verdict="vulnerable"):
    observed = []
    mock = AuditMockAdapter()
    def respond(request):
        assert request.headers["authorization"] == "Bearer test-v2-wire-secret"
        payload = json.loads(request.content)
        assert payload["stream"] is False and payload["model"] == "test-v2-wire"
        messages = payload["messages"]
        initial = json.loads(messages[1]["content"])
        observed.append((initial, payload))
        count = sum(item.get("role") == "assistant" for item in messages)
        symbol = initial.get("spec", {}).get("symbol_id")
        if explore and initial["phase"] == "investigate" and symbol and count == 1:
            response = {"content": None, "tool_calls": [{"id": "path-" + direction, "type": "function", "function": {
                "name": "trace_paths", "arguments": json.dumps({"symbol_id": symbol, "direction": direction, "limit": 2})}}
                for direction in ("callers", "callees")]}
        else:
            response = mock.complete(messages, payload.get("tools", [])).wire()
        if response.get("content"):
            output = json.loads(response["content"])
            output["simulation"] = False
            if initial["phase"] == "investigate":
                output.update(verdict=verdict, title="Protocol fixture: potential injection",
                    rationale="WIRE_FIXTURE_ORIGINAL_RATIONALE", component="service", attack_surface="public input",
                    root_cause="unvalidated command argument", preconditions=["attacker controls the input"], security_controls=[],
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if verdict == "vulnerable" else None,
                    cvss_rationale="Fixture metrics: network input, no privileges, high CIA." if verdict == "vulnerable" else None)
                ids, paths = set(map(UUID, output["evidence_ids"])), {}
                for message in messages:
                    if message.get("role") == "tool":
                        extra, found = references(json.loads(message["content"]))
                        ids.update(extra); paths.update(found)
                output["evidence_ids"] = [str(key) for key in sorted(ids, key=str)][:32]
                output["path_ids"] = list(paths)[:32]
            elif initial["phase"] == "challenge":
                output.update(recommendation="supported", rationale="Independent wire fixture result.")
                output["counterexamples"][0].update(scenario="A lower-privilege caller supplies an unexpected command argument.",
                    actor="unauthenticated API caller", input_or_state="caller-owned input, including delimiter characters",
                    path_condition="indexed API entry calls the operation without an observed ownership check",
                    rationale="Protocol fixture: inspect the supplied source for the proposed control.")
            else:
                output.update(suggestion="possible_false_positive", rationale="Fixture suggestion only, no human state authority.")
            if mutator:
                output = mutator(output, initial, messages)
            response["content"] = json.dumps(output, ensure_ascii=False)
        return httpx.Response(200, json={"choices": [{"finish_reason": "tool_calls" if response.get("tool_calls") else "stop", "message": response}]})
    config = LLMSettings(provider="openai", base_url="https://wire-fixture.invalid/v1", model="test-v2-wire", api_key="test-v2-wire-secret")
    model = AuditModelGateway(ModelIdentity(provider="openai", model=config.model, simulation=False, config_digest="b" * 64),
        OpenAIAdapter(config, httpx.MockTransport(respond)))
    return model, observed
