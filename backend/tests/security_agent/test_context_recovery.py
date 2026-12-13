"""No remote service or private snapshot is required for these regressions."""
import json
from copy import deepcopy
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.security_agent.core.config import ExecutionPolicy
from app.security_agent.core.context_manager import bounded_result
from app.security_agent.core.errors import AgentError
from app.security_agent.core.operation import read, save
from app.security_agent.core.orchestrator import step
from app.security_agent.core.state import evolve
from app.security_agent.gateways.model_gateway import ModelGateway
from app.security_agent.models import Event, Operation, WorkItem
from app.security_agent.schemas.common import ToolResult
from helpers import drain
from phase1_fixtures import start_phase1, wire_phase1
from test_security_api import client as _client

client = _client


def history():
    return [
        {"role":"system", "content":"scope"},
        {"role":"user", "content":"{}"},
        {"role":"assistant", "tool_calls":[{"id":"a","function":{
            "name":"submit_project_profile", "arguments":"原"*2000}}]},
        {"role":"tool", "tool_call_id":"a","content":ToolResult(
            call_id="a", tool_id="submit_project_profile", status="failed",
            error_code="recon_component_dependency_unverified").model_dump_json()},
        {"role":"assistant", "tool_calls":[{"id":"b","function":{
            "name":"get_recon_task_results","arguments":"{}"}}]},
        {"role":"tool","tool_call_id":"b","content":ToolResult(
            tool_id="get_recon_task_results",call_id="b",status="paginated",
            next_cursor="8",data={"items":["x"*4400]}).model_dump_json()},
        {"role":"assistant", "tool_calls":[{"id":"c","function":{
            "name":"get_recon_task_results","arguments":'{"cursor":8}'}}]},
    ]


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_admission_and_tool_delivery_use_same_envelope(protocol):
    gw = ModelGateway(None, None, protocol)
    policy = ExecutionPolicy(context_bytes=8000)
    messages = history()
    original = deepcopy(messages)
    defs = [{"info":"工具"}]
    events = []
    result = ToolResult(call_id="c", tool_id="get_recon_task_results",
                        status="complete", data={"items":["y"*2100]})
    wire, delivered = bounded_result(result, messages, defs, policy,
        measure=gw.measure, observe=lambda k,v: events.append((k,v)))
    assert delivered == result
    assert messages[:2] == original[:2] and messages[-1] == original[-1]
    assert gw.measure([*messages,wire],defs) <= 6000
    assert [m.get("tool_call_id") for m in messages] == [m.get("tool_call_id") for m in original]
    assert "recon_component_dependency_unverified" in messages[3]["content"]
    assert json.loads(messages[5]["content"])["next_cursor"] == "8"
    assert events[0][0] == "context_compacted"
    events.clear()
    with pytest.raises(AgentError, match="model_context_budget_exhausted"):
        gw.complete(original, defs, policy, lambda: pytest.fail("spent an attempt"),
                    lambda k,v: events.append((k,v)))
    report = events[0][1]
    assert report["sent"] is False
    assert report["total_bytes"] == gw.measure(original, defs)
    assert report["total_bytes"] == sum(report[k] for k in (
        "message_bytes", "definition_bytes", "envelope_bytes"))
    assert "原" not in str(report)


@pytest.mark.parametrize("status", ["complete", "failed"])
def test_delivery_limit_preserves_execution_status_not_evidence(status):
    result = ToolResult(tool_id="submit_project_profile", call_id="write", status=status,
        data={"note":"large"*1000}, error_code="rejected" if status=="failed" else None,
        evidence_ids=(uuid4(),) if status=="complete" else ())
    wire, shown = bounded_result(result, [], [], ExecutionPolicy(tool_result_bytes=512))
    assert shown.status == "truncated" and shown.error_code == result.error_code
    assert shown.data["execution_status"] == status and not shown.evidence_ids
    assert "large" not in wire["content"] and len(wire["content"].encode()) <= 512


@pytest.mark.parametrize("already_compacted", [False, True])
def test_legacy_synthesis_overflow_retry_preserves_child_results(repository, client, already_compacted):
    identifier, model = start_phase1(repository)
    for _ in range(80):
        state = step(repository[0], identifier, repository[1], model)
        with repository[0]() as db:
            work = db.scalar(select(WorkItem))
            if work.checkpoint and all(t["status"]=="complete" for t in work.recon_state["tasks"]):
                data = work.checkpoint["records"][-1]["checkpoint"]["channel_values"]["session"]
                if data["iterations"] >= 3:
                    break
    else:
        pytest.fail("did not reach synthesis")
    with repository[0].begin() as db:
        work = db.scalar(select(WorkItem))
        old = deepcopy(work.recon_state["tasks"])
        checkpoint = deepcopy(work.checkpoint)
        messages = checkpoint["records"][-1]["checkpoint"]["channel_values"]["session"]["messages"]
        messages[2]["content"] = "x"*110000
        work.checkpoint = checkpoint
        work.status = "failed"
        row = db.get(Operation,identifier)
        save(row, evolve(read(row), status="failed", error_code="model_context_budget_exhausted"))
    path = "/api/v1/security-agent/operations/"+identifier
    if already_compacted:
        from app.security_agent.observability.events import event
        with repository[0].begin() as db:
            event(db, read(db.get(Operation,identifier)), "model_call_failed",
                  {"cause":"context_limit","sent":False})
        assert not client.get(path).json()["data"]["can_retry_synthesis"]
        assert client.post(path+"/retry-synthesis").status_code == 409
        return
    assert client.get(path).json()["data"]["can_retry_synthesis"]
    assert client.post(path+"/retry-synthesis").status_code == 202
    assert client.post(path+"/retry-synthesis").status_code == 409
    with repository[0]() as db:
        assert read(db.get(Operation,identifier)).model_attempts == state.model_attempts
    final = drain(repository,identifier,model,count=100)
    assert final.status == "phase_1_completed"
    with repository[0]() as db:
        assert db.scalar(select(WorkItem)).recon_state["tasks"] == old
        assert db.scalar(select(Event).where(Event.kind=="context_compacted"))


@pytest.mark.parametrize("phase", [2,3])
def test_retry_resumes_only_completed_child_main(repository, client, phase):
    if phase == 2:
        from test_phase2_pipeline import start_phase2
        identifier, model = start_phase2(repository)
        marker = "THREAT_SYNTHESIS_CHECKPOINT"
    else:
        from test_phase3_pipeline import start_phase3
        identifier, model = start_phase3(repository)
        marker = "AUDIT_SYNTHESIS_CHECKPOINT"
    original = model.complete
    def fail_once(messages, *args):
        if any((r.get("content") or "").startswith(marker) for r in messages):
            model.complete = original
            raise AgentError("model_request_failed")
        return original(messages, *args)
    model.complete = fail_once
    state = drain(repository,identifier,model,count=512)
    assert state.status == "failed" and state.error_code == "model_request_failed"
    path = "/api/v1/security-agent/operations/"+identifier
    assert client.get(path).json()["data"]["can_retry_synthesis"]
    assert client.post(path+"/retry-synthesis").status_code == 202
    assert drain(repository,identifier,model,count=150).status == f"phase_{phase}_completed"


def test_public_events_tail_and_backward_paging_exclude_private(repository,client):
    identifier, _ = start_phase1(repository,trace_enabled=True)
    with repository[0].begin() as db:
        state=read(db.get(Operation,identifier))
        for i in range(310):
            db.add(Event(operation_id=identifier,session_id=str(state.session_id),phase=1,
                         kind="row", private=i%11==0, simulation=True, payload={"i":i}))
    path="/api/v1/security-agent/operations/"+identifier+"/events"
    ids=[]
    cursor={}
    while True:
        page=client.get(path,params={"latest":"true","limit":100,**cursor}).json()["data"]
        ids.extend(e["payload"]["i"] for e in page["entries"] if e["kind"]=="row")
        if page["next_before"] is None:
            break
        cursor={"before":page["next_before"]}
    assert ids==[i for i in reversed(range(310)) if i%11]
    assert client.get(path,params={"before":2}).status_code==422


def test_component_dependency_correction_is_scoped_and_not_public(repository):
    from phase1_fixtures import project
    repository = project(repository, {"pom.xml":"<project><artifactId>demo</artifactId></project>",
                                      "Value.java":"class Value {}"})
    injected = []
    def mutate(result, initial, messages):
        if not injected and result.tool_calls and result.tool_calls[0].function.name == "submit_project_profile":
            fn = result.tool_calls[0].function
            obj = json.loads(fn.arguments)
            obj["components"][0]["declared_dependencies"] = ["unknown-dependency-private"]
            fn.arguments = json.dumps(obj)
            injected.append(True)
        return result
    model, calls = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository,model)
    result = drain(repository,identifier,model,count=100)
    assert result.status == "phase_1_completed" and injected
    responses = [json.loads(m["content"]) for _,body in calls for m in body["messages"] if m["role"]=="tool"]
    invalid = next(r for r in responses if r.get("error_code")=="recon_component_dependency_unverified")
    assert "components[0].declared_dependencies" in invalid["limitations"][0]
    assert "read_dependency_manifest" in invalid["limitations"][1]
    with repository[0]() as session:
        assert all("unknown-dependency-private" not in str(e.payload) for e in session.scalars(select(Event)))
