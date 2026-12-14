"""OpenAI-compatible SSE, including mixed wire protocols and incomplete replies."""
import json
import httpx
import pytest
from sqlalchemy import select

from app.llm.adapter import LLMError, OpenAIAdapter
from app.llm.config import LLMSettings
from app.security_agent.models import Event
from helpers import drain
from phase1_fixtures import start_phase1, wire_phase1


def chunk(delta, reason=None):
    packet = {"choices": [{"index": 0, "delta": delta, "finish_reason": reason}]}
    return ("data: " + json.dumps(packet, ensure_ascii=False) + "\r\n\r\n").encode()


class SplitStream(httpx.SyncByteStream):
    def __init__(self, raw):
        self.raw = raw

    def __iter__(self):
        for i in range(0, len(self.raw), 3):
            yield self.raw[i:i+3]


def sse(raw):
    return httpx.Response(200, headers={"content-type": "text/event-stream; charset=utf-8"},
                          stream=SplitStream(raw))


DONE = b"data: [DONE]\n\n"


def stream_model(raw):
    cfg = LLMSettings(provider="openai", model="example", base_url="https://fixture.invalid/v1")
    return OpenAIAdapter(cfg, httpx.MockTransport(lambda _: sse(raw)), stream=True)


def test_sse_split_unicode_tool_fragments_and_trace_boundaries():
    def part(idx, text, **extra):
        return chunk({"tool_calls": [{"index": idx, "function": {"arguments": text, **extra},
                                       **({"id": "call"+str(idx)} if extra else {})}]})
    raw = (b": heartbeat\n\n" + chunk({"role":"assistant", "reasoning_content":"do-not-store"})
           + part(1, '{"id":', name="two") + part(0, '{"path":"', name="one")
           + part(1, "1}") + part(0, '中文"}') + chunk({}, "tool_calls") + DONE)
    events = []
    result = stream_model(raw).complete([], [], observer=lambda k,v: events.append((k,v)))
    assert [(t.function.name, json.loads(t.function.arguments)) for t in result.tool_calls] == [
        ("one", {"path":"中文"}), ("two", {"id":1})]
    assert events[0][1]["request"]["stream"] is True
    assert events[-1][1]["transport"] == "sse_assembled"
    assert "do-not-store" not in str(events)
    assert any(k == "model_stream_progress" for k,_ in events)


@pytest.mark.parametrize("raw", [
    chunk({"content":"partial"}) + DONE,
    chunk({"content":"partial"}, "stop"),
    chunk({"content":"partial"}, "length") + DONE,
    chunk({"tool_calls":[{"index":0,"id":"a","function":{"name":"x","arguments":"{"}}]}, "tool_calls") + DONE,
    chunk({"tool_calls":[{"index":1,"id":"a","function":{"name":"x","arguments":"{}"}}]}, "tool_calls") + DONE,
    chunk({"content":"partial"}, "stop") + chunk({"content":"extra"}) + DONE,
    b"data: {broken}\n\n" + DONE,
    b"data: " + b"x" * (2*1024*1024),
])
def test_stream_never_delivers_incomplete_output(raw):
    with pytest.raises(LLMError):
        stream_model(raw).complete([], [])


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_real_adapter_commits_progress_before_response_and_respects_private_trace(repository, protocol):
    model, _ = wire_phase1(protocol)
    transport = model.adapter.transport
    model.adapter.stream = True
    identifier, _ = start_phase1(repository, model)
    witnessed = []
    def respond(request):
        assert json.loads(request.content)["stream"]
        choice = transport.handle_request(request).json()["choices"][0]
        delta = choice["message"]
        for i, call in enumerate(delta.get("tool_calls", [])):
            call["index"] = i
        class Witness(httpx.SyncByteStream):
            def __iter__(self):
                yield chunk({"role":"assistant"})
                with repository[0]() as db:
                    events = db.scalars(select(Event).where(Event.operation_id==identifier,
                        Event.kind=="model_stream_progress")).all()
                    assert len(events) == len(witnessed)+1
                    assert all(type(v) is int for v in events[-1].payload.values())
                    witnessed.append(True)
                yield chunk(delta,choice["finish_reason"]) + DONE
        return httpx.Response(200, headers={"content-type":"text/event-stream"}, stream=Witness())
    model.adapter.transport = httpx.MockTransport(respond)
    result = drain(repository, identifier, model, count=120)
    assert result.status == "phase_1_completed", result.error_code
    assert len(witnessed) == result.model_attempts > 1
    with repository[0]() as db:
        assert db.scalar(select(Event).where(Event.private.is_(True))) is None


def test_provider_can_return_regular_json_for_stream_request():
    cfg = LLMSettings(provider="openai", model="example", base_url="https://fixture.invalid/v1")
    def respond(request):
        return httpx.Response(200, json={"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]})
    adapter = OpenAIAdapter(cfg, httpx.MockTransport(respond), stream=True)
    observed = []
    assert adapter.complete([], [], observer=lambda k,v: observed.append((k,v))).content=="ok"
    assert observed[-1][1]["transport"]=="json"


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("count", [6, 16, 17])
def test_batched_calls_keep_order_and_reject_oversize_atomically(stream, count):
    names = ["list_repository_files", "get_component_metadata", "collect_interface_metadata",
             "read_dependency_manifest", "get_deployment_metadata", "get_build_metadata"]
    calls = [{"id": f"call-{i}", "type": "function", "function": {
        "name": names[i % len(names)], "arguments": json.dumps({"limit": 50 if i == 0 else 20})
    }} for i in range(count)]
    if stream:
        raw = b"".join(chunk({"tool_calls": [dict(call, index=i)]})
                       for i, call in enumerate(calls)) + chunk({}, "tool_calls") + DONE
        adapter = stream_model(raw)
    else:
        packet = {"choices": [{"finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": "", "tool_calls": calls}}]}
        cfg = LLMSettings(provider="openai", model="example", base_url="https://fixture.invalid/v1")
        adapter = OpenAIAdapter(cfg, httpx.MockTransport(lambda _: httpx.Response(200, json=packet)))
    if count > 16:
        with pytest.raises(LLMError):
            adapter.complete([], [])
    else:
        assert adapter.complete([], []).wire()["tool_calls"] == calls
