import hashlib
import json
from uuid import uuid4
import pytest
from sqlalchemy import select

from app.security_agent.core.operation import read
from app.security_agent.models import Event, Operation
from app.security_agent.core.paging import fit_page, schema_for_model
from app.security_agent.core.errors import AgentError
from app.security_agent.observability.events import EventBuffer
from app.security_agent.gateways.model_diagnostics import usage_summary, trace_response
from test_security_api import client as _client, archive
from helpers import start, drain

client = _client
base = "/api/v1/security-agent"


def account(name, **options):
    return {"name": name, "sha256": hashlib.sha256((name*32).encode()).hexdigest(),
            "role":"operator", **options}


def headers(name):
    return {"Authorization":"Bearer "+name*32}


def test_isolation_and_private_trace(repository, monkeypatch, client):
    monkeypatch.setenv("AUDIT_ACCESS_POLICY", "invalid")
    assert client.get(base+"/statistics").status_code == 503
    accounts = [account("first",trace=True),account("second",role="reader"),account("manager",role="admin")]
    monkeypatch.setenv("AUDIT_ACCESS_POLICY", json.dumps(accounts))
    assert client.get(base+"/operations").status_code == 401
    assert client.get("/api/v1/dashboard",headers=headers("first")).status_code == 403
    assert client.get("/api/v1/access",headers=headers("first")).json()["data"]["trace"]
    create = client.post(base+"/uploads",headers=headers("first"),
        files={"archive":("a.zip",archive())},data={"project_name":"记录项目","trace_enabled":"true"})
    assert create.status_code == 202, create.text
    data = create.json()["data"]
    path = base+"/operations/"+data["id"]
    for who, expected in [("first",1),("second",0),("manager",1)]:
        items = client.get(base+"/operations?q=记录",headers=headers(who)).json()["data"]
        assert len(items)==expected
        assert len(client.get(base+"/statistics",headers=headers(who)).json()["data"]["simulation"])==expected
    for suffix in ["","/events","/report","/metrics","/phase-3/tasks","/artifacts"]:
        assert client.get(path+suffix,headers=headers("second")).status_code==404
    assert client.get(path+"/trace",headers=headers("manager")).status_code == 403
    accounts[1]["projects"]=[data["state"]["project_id"]]
    monkeypatch.setenv("AUDIT_ACCESS_POLICY",json.dumps(accounts))
    assert client.get(path,headers=headers("second")).status_code == 200
    assert client.get(path+"/trace",headers=headers("second")).status_code==403
    assert client.post(path+"/control",json={"action":"pause"},headers=headers("second")).status_code==403
    assert client.get(path+"/report",headers=headers("first")).json()["data"]["warnings"]
    assert client.get(path+"/metrics",headers=headers("first")).json()["data"]["model_attempts"]==0


def test_human_only_revision_conflict(repository, client, monkeypatch):
    from test_phase3_pipeline import sample, ae_oracle, wire_phase3, project, start_phase3
    repo=project(repository,sample("A"))
    model,_=wire_phase3("native",ae_oracle("A"))
    identifier,_=start_phase3(repo,model)
    assert drain(repo,identifier,model,count=1400).status == "phase_3_completed"
    path=base+"/operations/"+identifier
    report=client.get(path+"/report").json()["data"]
    assert report["checks"] and report["items"] and not report["can_review"]
    target=path+"/candidates/"+report["items"][0]["id"]+"/reviews"
    body={"verdict":"false_positive","note":"人工测试备注","revision":0}
    assert client.post(target,json=body).status_code==403
    monkeypatch.setenv("AUDIT_ACCESS_POLICY",json.dumps([account("owner",role="admin",review=True)]))
    client.headers.update(headers("owner"))
    assert client.post(target,json=body).status_code==201
    assert client.post(target,json=body).status_code==409
    assert client.post(target,json=dict(body,operator="someone")).status_code==422
    page=client.get(path+"/report?verdict=false_positive").json()["data"]
    assert page["total"]==1 and page["items"][0]["history"][0]["operator"]=="owner"
    assert client.post(target,json=dict(body,verdict="pending",revision=1)).status_code==201
    assert client.get(path+"/report?verdict=false_positive").json()["data"]["total"]==0


def test_trace_rotation_keeps_newest(repository,client):
    identifier,model=start(repository,trace_enabled=True,trace_byte_limit=200)
    for i in range(8):
        with repository[0].begin() as db:
            buffer=EventBuffer(read(db.get(Operation,identifier)),model)
            buffer.observe("model_response",{"text":str(i)*66})
            buffer.observe("safe",{})
            buffer.size=80+min(i,2)*80
            buffer.rotate(db)
            buffer.flush(db)
    path=base+"/operations/"+identifier
    page=client.get(path+"/trace?latest=true&limit=1").json()["data"]
    assert page["entries"][0]["payload"]["text"]=="7"*66 and page["next_before"]
    with repository[0]() as db:
        assert len(db.scalars(select(Event).where(Event.kind=="safe")).all())==8
        assert len(db.scalars(select(Event).where(Event.private.is_(True))).all())==2


def test_adaptive_paging_scopes_receipts():
    payload={"status":"complete","data":{"items":["数据"*100]*5,"fact_indexes":list(range(5))}}
    page=fit_page(payload,10,1800)
    assert page["status"]=="paginated"
    assert len(page["data"]["items"])==2 and page["next_cursor"]=="12"
    assert page["data"]["fact_indexes"]==[0,1]
    with pytest.raises(AgentError,match="page_item_too_large"):
        fit_page(page,10,512)
    assert schema_for_model({"title":"Cls","properties":{"title":{"title":"X","type":"string"}}})=={"properties":{"title":{"type":"string"}}}


def test_usage_has_strict_public_allowlist():
    payload={"format":"openai_http","body":json.dumps({"choices":[{"message":{"reasoning_content":"hidden","content":"visible"}}],
        "usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":True,"prompt_tokens_details":{"cached_tokens":2},"vendor":"private"}})}
    assert usage_summary(payload)=={"prompt_tokens":3,"completion_tokens":4,"cached_tokens":2}
    assert "hidden" not in str(trace_response(payload))


def test_stage_profile_components_and_omit_owned_fields(repository):
    from phase1_fixtures import start_phase1, wire_phase1
    staged=[]
    def mutate(result, initial, messages):
        if result.tool_calls:
            fn=result.tool_calls[0].function
            if fn.name=="submit_project_profile":
                args=json.loads(fn.arguments)
                if not staged:
                    staged.append(True)
                    fn.name="stage_profile_components"
                    fn.arguments=json.dumps({"components":args["components"]})
                else:
                    args["components"]=[]
                    fn.arguments=json.dumps(args)
        elif initial.get("task"):
            data=json.loads(result.content)
            for key in ("operation_id","session_id","task_id","phase","simulation"):
                del data[key]
            result.content=json.dumps(data)
        return result
    model,_=wire_phase1(mutator=mutate)
    identifier,_=start_phase1(repository,model)
    state=drain(repository,identifier,model,count=100)
    assert state.status=="phase_1_completed" and staged


def test_fragments_preserve_exact_json_and_advance_cursor():
    from app.security_agent.core.paging import result_fragment
    item={"task_id":str(uuid4()),"text":'目录😀"\\'*300}
    offset=0
    text=""
    while True:
        page=result_fragment(item,0,offset,2,1200)
        part=page["data"]["fragment"]
        assert part["end"]>offset and part["start"]==offset
        text+=part["text"]
        offset=part["end"]
        assert len(json.dumps(page,ensure_ascii=False).encode())<=1200
        if offset==part["total"]:
            assert page["next_cursor"]=="1"
            break
        assert page["next_cursor"]==f"0:{offset}"
    assert json.loads(text)==item


def test_recovery_rotates_batches_and_skips_active_leases(repository,monkeypatch):
    from app.security_agent import worker
    from app.security_agent.core.operation import claim
    ids=[start(repository)[0] for _ in range(103)]
    with repository[0].begin() as session:
        claim(session,ids[1])
    dispatched=[]
    monkeypatch.setattr(worker,"SessionLocal",repository[0])
    monkeypatch.setattr(worker,"enqueue",dispatched.append)
    monkeypatch.setenv("AUDIT_SECURITY_AGENT_ENABLED","true")
    worker.sweep()
    assert len(dispatched)==100
    worker.sweep()
    assert set(dispatched)==set(ids)-{ids[1]}


def test_cost_requires_matching_model_and_complete_billing_details(monkeypatch):
    from app.agent_console import estimate
    usage=dict(metered=2,prompt_tokens=1000,completion_tokens=100,cached_tokens=500,cache_reports=2)
    monkeypatch.setenv("AUDIT_MODEL_RATE",json.dumps(dict(
        model="test",currency="CNY",input_per_million=5,output_per_million=10,cached_per_million=1)))
    assert estimate("test",usage)=={"amount":"0.00400000","currency":"CNY"}
    assert "unavailable" in estimate("other",usage)
    assert "unavailable" in estimate("test",dict(usage,cache_reports=1))
    assert not estimate("test",{})
