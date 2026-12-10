from copy import deepcopy
from html.parser import HTMLParser
import json
from uuid import uuid4

import pytest
from pydantic import ValidationError
from pypdf import PdfReader
from sqlalchemy import select

from app.agent_v2.audit.contracts import ClaimOutput
from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.errors import V2Error
from app.agent_v2.gateways.presentation import PresentationGateway, translation_batches
from app.agent_v2.gateways.report import sarif
from app.agent_v2.models import AuditClaim, AuditReport, AuditRun, AuditTask
from app.agent_v2.service import read_state
from app.llm.adapter import ModelMessage
from app.models import Finding, FindingReview, ReviewStatus
from app.reports.render import render_html, render_pdf
from app.reports.schemas import ReportSnapshot
from app.reports.v2_view import group, present
from audit_fixtures import protocol_gateway
from r3_fixtures import real_gateway
from test_audit_api import client
from test_project_audit import start, drain
from test_audit_postgres import TARGETS, pg_repository


EXAMPLES = [
    "CodeGenerator.main is a developer-only MyBatis-Plus scaffolding tool with no attacker-reachable SQL sink",
    "IOException in addProduct rethrown as RuntimeException; no security impact identified",
]


def prepare(repository, tmp_path, verdict="vulnerable", **options):
    def mutate(output, initial, messages):
        if initial["phase"] == "investigate":
            output["title"] = EXAMPLES[0] if verdict == "no_issue" else "Potential command injection"
        return output
    model, _ = protocol_gateway(mutate, verdict=verdict)
    baseline, _ = real_gateway()
    identifier, _ = start(repository, {"a.py": "def a(x):\n return x + 1\n"}, model=model, **options)
    state = drain(repository, identifier, model, tmp_path, baseline_gateway=baseline)
    assert state.status == "completed"
    with repository[0]() as session:
        report = session.scalar(select(AuditReport).where(AuditReport.run_id == identifier, AuditReport.kind == "vulnerability"))
        return identifier, model, deepcopy(report.document)


def snapshot(data):
    return ReportSnapshot(report_id=data["report_id"], generated_at=data["generated_at"], project={}, scan={}, repository={},
        selection={}, metrics={}, warnings=[], findings=[], files=[], flows=[], agent_runs=[], v2=data)


@pytest.mark.parametrize("title", EXAMPLES)
def test_non_security_examples_remain_records_not_risks_or_sarif(repository, client, tmp_path, title):
    identifier, _, data = prepare(repository, tmp_path, verdict="no_issue")
    item = data["claims"][0]
    item["claim"]["title"] = title
    assert group(item) == "no_issue" and present(item)["cvss"] is None
    assert sarif(data)["runs"][0]["results"] == []
    page = client.get(f"/api/v1/agent-v2/runs/{identifier}/results").json()["data"]
    assert page["total"] == 0 and page["counts"]["risk"] == 0 and page["counts"]["no_issue"] == 1
    records = client.get(f"/api/v1/agent-v2/runs/{identifier}/results", params={"group":"no_issue"}).json()["data"]
    assert records["total"] == 1 and records["items"][0]["group_label"] == "本次未发现安全问题"
    legacy = client.get(f"/api/v1/agent-runs/{identifier}/assessments").json()["data"]
    assert legacy[0]["verdict"] == "no_issue"
    with repository[0]() as session:
        assert not session.scalar(select(Finding).where(Finding.job_id == read_state(session.get(AuditRun, identifier)).request.job_id.__str__()))


def test_needs_context_and_simulation_are_not_vulnerability_results(repository, client, tmp_path):
    identifier, _, data = prepare(repository, tmp_path, verdict="needs_context")
    assert sarif(data)["runs"][0]["results"] == []
    page = client.get(f"/api/v1/agent-v2/runs/{identifier}/results").json()["data"]
    assert page["counts"]["needs_context"] == 1 and page["total"] == 0
    original = deepcopy(data["claims"][0])
    original["claim"]["simulation"] = True
    assert group(original) == "simulation"


def test_human_decisions_take_priority_and_display_does_not_write_review(repository, client, tmp_path):
    identifier, _, data = prepare(repository, tmp_path)
    finding_id = data["findings"][0]["id"]
    with repository[0].begin() as session:
        finding = session.get(Finding, finding_id)
        finding.status = ReviewStatus.confirmed
        session.add(FindingReview(finding_id=finding_id, status=ReviewStatus.confirmed, note="人工确认，不允许AI覆盖"))
    endpoint = f"/api/v1/agent-v2/runs/{identifier}/results"
    view = client.get(endpoint).json()["data"]
    assert view["items"][0]["group"] == "confirmed"
    item = deepcopy(data["claims"][0]); item["claim"]["verdict"] = "no_issue"
    assert group(item, "confirmed") == "confirmed" and group(item, "false_positive") == "false_positive"
    assert client.get("/api/v1/agent-v2/finding-presentations", params={"ids":finding_id}).json()["data"][finding_id]["group"] == "confirmed"
    with repository[0]() as session:
        assert session.get(Finding, finding_id).status == ReviewStatus.confirmed
        assert session.scalar(select(FindingReview.note).where(FindingReview.finding_id == finding_id)) == "人工确认，不允许AI覆盖"


def test_result_detail_is_scoped_paginated_and_preserves_original(repository, client, tmp_path):
    identifier, _, data = prepare(repository, tmp_path)
    other, _ = start(repository, {"other.py":"value=1\n"})
    key = data["claims"][0]["id"]
    detail = client.get(f"/api/v1/agent-v2/runs/{identifier}/results/{key}")
    assert detail.headers["cache-control"] == "no-store"
    value = detail.json()["data"]
    assert value["original"]["title"] == "Potential command injection" and value["evidence"]
    assert value["view"]["title"] != value["original"]["title"]
    assert client.get(f"/api/v1/agent-v2/runs/{other}/results/{key}").status_code == 404
    root = f"/api/v1/agent-v2/runs/{identifier}/results"
    assert client.get(root, params={"offset":1}).json()["data"]["items"] == []
    assert client.get(root, params={"group":"failed"}).status_code == 422
    assert client.get(root, params={"limit":101}).status_code == 422
    assert client.get("/api/v1/agent-v2/finding-presentations", params={"ids":"invalid"}).status_code == 422


class Links(HTMLParser):
    def __init__(self):
        super().__init__(); self.ids=set(); self.links=[]
    def handle_starttag(self, tag, attributes):
        values=dict(attributes)
        if "id" in values:self.ids.add(values["id"])
        if tag=="a" and values.get("href", "").startswith("#"):self.links.append(values["href"][1:])


def test_html_has_valid_directory_risk_summary_and_escaped_folded_records(repository, tmp_path):
    _, _, data = prepare(repository, tmp_path)
    base = deepcopy(data["claims"][0])
    for title in EXAMPLES:
        item=deepcopy(base);item["id"]=str(uuid4());item["claim"].update(title=title,verdict="no_issue")
        item["cvss"]=None;item["finding_id"]=None;data["claims"].append(item)
    data["claims"][0]["claim"]["rationale"] = '<script>alert("repository")</script>'
    data["presentation"]={"entries":{base["id"]:{"title":"命令参数缺少校验的风险候选","summary":"攻击者可能控制命令参数，具体入口仍需人工复核。","recommendation":"使用参数列表并验证输入。"}}}
    html=render_html(snapshot(data))
    parsed=Links();parsed.feed(html)
    assert set(parsed.links)<=parsed.ids
    assert "重点风险速览" in html and "命令参数缺少校验" in html and "展开未发现问题的调查记录" in html
    assert "<script>" not in html and "&lt;script&gt;" in html
    risk=html[html.index('id="group-pending"'):html.index('id="group-no_issue"')]
    assert all(title not in risk for title in EXAMPLES)


def test_pdf_has_clickable_contents_bookmarks_and_compact_non_risk_records(repository, tmp_path):
    _, _, data=prepare(repository,tmp_path,verdict="no_issue")
    data["claims"]=[{**deepcopy(data["claims"][0]),"id":str(uuid4())} for _ in range(120)]
    output=tmp_path/"compact.pdf"
    render_pdf(snapshot(data),output)
    reader=PdfReader(output)
    assert reader.outline and any(page.get("/Annots") for page in reader.pages)
    text="\n".join(page.extract_text() for page in reader.pages)
    assert "报告目录" in text and "非漏洞调查记录" in text
    assert len(reader.pages)<10 and EXAMPLES[0] not in text


def test_translation_validates_keys_language_and_cannot_change_security_fields(repository,tmp_path):
    _, _, document=prepare(repository,tmp_path)
    before=deepcopy(document);ids=[document["claims"][0]["id"]]
    class Model:
        def complete(self,messages,*args):
            assert "WIRE_FIXTURE_ORIGINAL_RATIONALE" in messages[1]["content"]
            return ModelMessage(content=json.dumps({"entries":{"0":{"title":"待核实的安全风险","summary":"原始材料提出风险，尚需人工复核。","recommendation":"核实入口与安全控制。"}}},ensure_ascii=False))
    translated=PresentationGateway.translate(document,ids,Model(),32000,None,None)
    assert set(translated)==set(ids) and document==before
    class Invalid:
        def complete(self,*args):
            return ModelMessage(content=json.dumps({"entries":{"0":{"title":"安全风险","summary":"安全风险摘要","recommendation":"安全建议","verdict":"vulnerable"}}}))
    with pytest.raises(V2Error,match="report_translation_invalid"):
        PresentationGateway.translate(document,ids,Invalid(),32000,None,None)
    assert list(translation_batches(document))==[ids]


def test_new_claim_schema_rejects_non_security_vulnerability_and_missing_impact(repository,tmp_path):
    _, _, document=prepare(repository,tmp_path)
    claim=document["claims"][0]["claim"]
    with pytest.raises(ValidationError):ClaimOutput.model_validate({**claim,"security_relevance":"non_security"})
    with pytest.raises(ValidationError):ClaimOutput.model_validate({**claim,"security_relevance":"security","security_impact":None})
    assert ClaimOutput.model_validate({**claim,"security_relevance":"security","security_impact":"攻击者控制参数可能影响命令执行。"})
    item=deepcopy(document["claims"][0]);item["challenge"]["recommendation"]="contested"
    assert group(item)=="needs_context" and group(item,"confirmed")=="confirmed"


def test_historical_report_regeneration_localizes_without_rescanning_or_rewriting_claims(repository,client,tmp_path,monkeypatch):
    identifier,model,old=prepare(repository,tmp_path)
    original=deepcopy(old["claims"][0]["claim"])
    def translate(document,ids,*_):
        return {key:{"title":"权限边界待核实的风险候选","summary":"该风险由原始调查提出，仍需人工确认实际安全影响。","recommendation":"补充校验与权限控制。"} for key in ids}
    monkeypatch.setattr(PresentationGateway,"translate",staticmethod(translate))
    response=client.post(f"/api/v1/agent-v2/runs/{identifier}/reports")
    assert response.status_code==202
    with repository[0]() as session:
        previous=read_state(session.get(AuditRun,identifier));before=(previous.baseline_calls_reserved,previous.model_calls)
    changed=model.identity.model_copy(update={"config_digest":"b"*64})
    model.identity=changed
    from app.agent_v2 import worker
    monkeypatch.setattr(worker,"SessionLocal",repository[0]);monkeypatch.setattr(worker,"get_storage",lambda:repository[1])
    monkeypatch.setattr(worker,"audit_model",lambda _:model);monkeypatch.setattr(worker.project_step,"apply_async",lambda **_:None)
    worker.project_step.run(identifier)  # Report-only work must survive the prompt version change.
    state=drain(repository,identifier,model,tmp_path)
    assert state.status=="completed" and (state.baseline_calls_reserved,state.model_calls)==before
    views=client.get(f"/api/v1/agent-v2/runs/{identifier}/results").json()["data"]
    assert views["items"][0]["title"]=="权限边界待核实的风险候选"
    with repository[0]() as session:
        assert session.get(AuditClaim,old["claims"][0]["id"]).claim==original
        assert session.scalar(select(AuditReport.document).where(AuditReport.id==old["report_id"]))==old


def test_same_published_finding_is_deduplicated_without_deleting_investigations(repository,client,tmp_path):
    identifier,_,data=prepare(repository,tmp_path)
    with repository[0].begin() as session:
        original=session.get(AuditClaim,data["claims"][0]["id"])
        task=AuditTask(id=str(uuid4()),run_id=identifier,key="second-investigation",kind="investigate",status="completed",priority=0,payload={},checkpoint={})
        session.add(task);session.flush()
        session.add(AuditClaim(id=str(uuid4()),run_id=identifier,task_id=task.id,claim=deepcopy(original.claim),paths=original.paths,cvss=original.cvss,finding_id=original.finding_id))
    page=client.get(f"/api/v1/agent-v2/runs/{identifier}/results").json()["data"]
    assert page["total"]==1 and page["items"][0]["investigation_count"]==2
    with repository[0]() as session:
        assert len(session.scalars(select(AuditClaim).where(AuditClaim.run_id==identifier)).all())==2


@pytest.mark.parametrize("pg_repository",TARGETS,indirect=True)
def test_postgres_parallel_translation_merges_and_rendering_waits_for_every_batch(pg_repository,tmp_path,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from app.agent_v2.audit.service import execute_lease
    from app.agent_v2.audit.tasks import claim
    from app.agent_v2.audit.results import results
    model,_=protocol_gateway();baseline,_=real_gateway()
    identifier,_=start(pg_repository,{f"file{i}.py":f"value={i}\n" for i in range(5)},model=model)
    processor=TaskProcessor(pg_repository[1],model,baseline_gateway=baseline)
    for _ in range(100):
        state=run_one(pg_repository[0],identifier,processor)
        if state.phase=="report":break
    else:raise AssertionError("Fixture did not reach report phase")
    run_one(pg_repository[0],identifier,processor)  # Freeze and enqueue bounded localization batches.
    with pg_repository[0]() as session:
        report=session.scalar(select(AuditReport).where(AuditReport.run_id==identifier,AuditReport.kind=="vulnerability"))
        assert report.document["presentation"]["batches"]==2 and not report.artifacts
    barrier=Barrier(2)
    def translate(document,ids,*_):
        barrier.wait(timeout=15)
        return {key:{"title":"中文风险标题","summary":"中文风险摘要，仍需人工审核。","recommendation":"中文修复建议。"} for key in ids}
    monkeypatch.setattr(PresentationGateway,"translate",staticmethod(translate))
    leases=[]
    for _ in range(2):
        with pg_repository[0].begin() as session:leases.append(claim(session,identifier))
    assert all(leases)
    with ThreadPoolExecutor(2) as pool:
        assert list(pool.map(lambda lease:execute_lease(pg_repository[0],lease,processor),leases))==[None,None]
    with pg_repository[0]() as session:
        saved=session.get(AuditReport,report.id)
        assert len(saved.document["presentation"]["entries"])==5 and not saved.artifacts
        cards=results(session,identifier)
        assert cards.total==5 and all(card.title=="中文风险标题" for card in cards.items)
